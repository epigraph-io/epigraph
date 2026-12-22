-- ===================================================================
-- 430-undo.sql: take migration 430 (share keyed on the owner group's
-- writers; the legacy re-own excludes every signing-key holder) back out, in
-- ONE transaction, on the migration (superuser) DSN.
--
-- WHAT IT DOES: re-states 406's `epigraph_share_claims_with_team` body and
-- 253's `epigraph_reown_legacy_edges_to_signer` body, byte for byte
-- (CREATE OR REPLACE keeps owner and ACL). Afterwards a share again admits
-- the claim's author or the home group's admin only (`refused_not_author`),
-- and arm (d) of the re-own again skips a signing-key holder credited with
-- any claim.
--
-- GUARD: it refuses (55000, nothing changed) unless each body is 430's or
-- already its predecessor's (then that re-statement is a no-op), so it never
-- reverts a later re-statement. Idempotent.
--
-- ORDER: run this BEFORE `docs/runbooks/406-undo.sql` or
-- `docs/runbooks/253-undo.sql`. 406-undo refuses a body that is not 406's;
-- 253-undo has no guard and, run over 430, would restore 120's body.
--
-- WHAT IT LEAVES:
--   * claims a writer shared while 430 was applied stay in their team (a
--     share is undone by `narrow_claims` or the maintenance path, never by a
--     schema undo), with their `claim.shared_with_team` audit rows;
--   * edges a 430 run of the re-own re-owned (only to signers 253 would
--     re-own too: 430 excludes more, never fewer), with their audit rows;
--   * 430's `_sqlx_migrations` row; delete it as well if 430 is to be
--     re-applied by `epigraph-migrate`:
--       DELETE FROM _sqlx_migrations WHERE version = 430;
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE v_share text; v_reown text;
BEGIN
    SELECT md5(p.prosrc) INTO v_share FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_share_claims_with_team(uuid[], uuid, text)');
    SELECT md5(p.prosrc) INTO v_reown FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_reown_legacy_edges_to_signer(integer, uuid[])');
    IF v_share IS NULL OR v_share NOT IN ('6429264d66a3639b738ea09a7532109c', '7f03444bdae4226e4a2ea8d5fe5e9882')
       OR v_reown IS NULL
       OR v_reown NOT IN ('2f36bf6c5661509d3b9bd892705e6533', '14e5c346d7e41cbb3d16efec2fc05638') THEN
        RAISE EXCEPTION '430-undo: epigraph_share_claims_with_team (prosrc md5 %) or '
                        'epigraph_reown_legacy_edges_to_signer (prosrc md5 %) is neither 430''s '
                        'nor its predecessor''s (406''s, 253''s) body; a later migration '
                        're-stated it, undo that first; nothing was changed',
                        COALESCE(v_share, '(absent)'), COALESCE(v_reown, '(absent)')
            USING ERRCODE = '55000';
    END IF;
END $$;

-- 406's body, byte for byte.
CREATE OR REPLACE FUNCTION public.epigraph_share_claims_with_team(
    p_claim_ids uuid[], p_group_id uuid, p_reason text)
RETURNS TABLE (claim_id uuid, outcome text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_principal uuid := public.epigraph_principal_id();
    v_readable uuid[] := public.epigraph_session_groups();
    v_home uuid;
    v_home_admin boolean;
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
    v_human uuid;
    v_operated boolean;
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

    -- Section 1: an operated agent acts on no authority of its own.
    v_human := public.epigraph_human_of(v_principal, false);
    v_operated := v_human IS NOT NULL AND v_human <> v_principal;

    SELECT a.operator_group_id INTO v_home FROM public.epigraph_operator_actor(v_principal) a;
    IF v_home IS NULL THEN
        SELECT g.id INTO v_home FROM public.groups g
         WHERE g.did_key = 'did:epigraph:personal:' || v_principal::text
           AND g.kind = 'personal';
    END IF;
    v_home_admin := v_home IS NOT NULL AND EXISTS (
        SELECT 1 FROM public.epigraph_live_memberships(v_principal) m
         WHERE m.group_id = v_home AND m.role = 'admin');
    v_team_ok := p_group_id IS DISTINCT FROM v_home AND EXISTS (
        SELECT 1 FROM public.epigraph_writable_teams(v_principal) t
         WHERE t.group_id = p_group_id AND t.via = 'own');

    -- Lock, then classify (206 section 4, and its header).
    PERFORM 1 FROM public.claims c
      WHERE c.id = ANY(v_ids) AND c.visibility::text = 'group'
        AND c.owner_group_id = ANY(COALESCE(v_readable, ARRAY[]::uuid[]))
      ORDER BY c.id FOR NO KEY UPDATE;

    SELECT array_agg(i.id ORDER BY i.id),
           array_agg(CASE
             WHEN c.id IS NULL
                  OR NOT (c.visibility::text = 'public'
                          OR c.owner_group_id = ANY(COALESCE(v_readable, ARRAY[]::uuid[])))
               THEN 'not_found'
             WHEN v_operated THEN 'refused_not_human'
             WHEN c.visibility::text <> 'group' OR c.owner_group_id IS DISTINCT FROM v_home
               THEN 'refused_not_private'
             WHEN c.agent_id IS DISTINCT FROM v_principal AND NOT v_home_admin
               THEN 'refused_not_author'
             WHEN EXISTS (SELECT 1 FROM public.claim_encryption ce WHERE ce.claim_id = c.id)
               THEN 'refused_sealed'
             WHEN NOT v_team_ok THEN 'refused_not_team_writer'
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

-- 253's body, byte for byte.
CREATE OR REPLACE FUNCTION public.epigraph_reown_legacy_edges_to_signer(
    p_limit integer, p_exclude_signers uuid[])
RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    v_n bigint;
    v_named uuid[];
    v_claim uuid[];
    v_edge uuid[];
    v_key uuid[];
    v_auto uuid[];
BEGIN
    IF p_exclude_signers IS NULL THEN
        RAISE EXCEPTION 'RLE01: p_exclude_signers is mandatory; pass every non-author signing '
            'key (an empty array only when there is none); nothing was re-owned'
            USING ERRCODE = '22004';
    END IF;
    -- 253: the server signers, looked up (header section 2), arm by arm so
    -- the audit row can name them.
    -- (a) the API's registered edge signer.
    SELECT COALESCE(array_agg(a.id ORDER BY a.id), '{}'::uuid[]) INTO v_named
      FROM public.agents a
     WHERE a.display_name = 'epigraph-api-signer';
    -- (b) signed a claim another agent authored.
    SELECT COALESCE(array_agg(DISTINCT c.signer_id ORDER BY c.signer_id), '{}'::uuid[])
      INTO v_claim
      FROM public.claims c
     WHERE c.signer_id IS NOT NULL
       AND c.signer_id <> c.agent_id;
    -- (c) signed an edge another writer recorded.
    SELECT COALESCE(array_agg(DISTINCT x.signer_id ORDER BY x.signer_id), '{}'::uuid[])
      INTO v_edge
      FROM (SELECT DISTINCT e.signer_id, e.writer_group_id
              FROM public.edges e
             WHERE e.signer_id IS NOT NULL
               AND e.writer_group_id IS NOT NULL
               AND e.writer_group_id <> '00000000-0000-0000-0000-000000000000'::uuid) x
     WHERE x.writer_group_id IS DISTINCT FROM COALESCE(
             (SELECT o.operator_group_id
                FROM public.epigraph_operator_of_author(x.signer_id) o
               ORDER BY o.retired, o.operator_id LIMIT 1),
             (SELECT g.id FROM public.groups g
               WHERE g.did_key = 'did:epigraph:personal:' || x.signer_id::text
                 AND g.kind = 'personal'
                 AND g.created_by_agent_id = x.signer_id));
    -- (d) a signing-key agent that signs edges and authors no claim.
    SELECT COALESCE(array_agg(DISTINCT k.agent_id ORDER BY k.agent_id), '{}'::uuid[])
      INTO v_key
      FROM public.agent_keys k
     WHERE lower(btrim(k.key_type)) = 'signing'
       AND EXISTS (SELECT 1 FROM public.edges e WHERE e.signer_id = k.agent_id)
       AND NOT EXISTS (SELECT 1 FROM public.claims c WHERE c.agent_id = k.agent_id);
    v_auto := ARRAY(SELECT DISTINCT u.id
                      FROM unnest(v_named || v_claim || v_edge || v_key) u(id)
                     ORDER BY u.id);
    WITH base AS (
        SELECT e.id,
               COALESCE(
                 (SELECT o.operator_group_id
                    FROM public.epigraph_operator_of_author(e.signer_id) o
                   ORDER BY o.retired, o.operator_id LIMIT 1),
                 (SELECT g.id FROM public.groups g
                   WHERE g.did_key = 'did:epigraph:personal:' || e.signer_id::text
                     AND g.kind = 'personal'
                     AND g.created_by_agent_id = e.signer_id)) AS w
          FROM public.edges e
          CROSS JOIN LATERAL public.epigraph_node_tenancy(e.source_id, e.source_type) s
          CROSS JOIN LATERAL public.epigraph_node_tenancy(e.target_id, e.target_type) t
         WHERE e.visibility = 'public'
           AND e.owner_group_id = '00000000-0000-0000-0000-000000000000'::uuid
           AND e.signer_id IS NOT NULL
           AND e.signer_id <> ALL (p_exclude_signers)
           AND e.signer_id <> ALL (v_auto)
           AND public.epigraph_edge_writer_scope(e.source_type, e.target_type)
           AND s.v = 'public' AND t.v = 'public'
    ), cand AS (
        SELECT b.id, b.w FROM base b
         WHERE b.w IS NOT NULL
         ORDER BY b.id
         LIMIT p_limit
    )
    UPDATE public.edges e
       SET owner_group_id = cand.w, writer_group_id = cand.w
      FROM cand
     WHERE e.id = cand.id;
    GET DIAGNOSTICS v_n = ROW_COUNT;
    IF v_n > 0 THEN
        INSERT INTO public.security_events (event_type, agent_id, success, details)
        VALUES ('edges.legacy_signer_reown', NULL, true,
                jsonb_build_object('rows', v_n, 'limit', p_limit,
                                   'excluded_signers', cardinality(p_exclude_signers),
                                   'auto_excluded_signers', cardinality(v_auto),
                                   'auto_excluded', jsonb_build_object(
                                       'api_signer_name', to_jsonb(v_named),
                                       'signed_anothers_claim', to_jsonb(v_claim),
                                       'signed_anothers_edge', to_jsonb(v_edge),
                                       'signing_key_no_claim', to_jsonb(v_key)),
                                   'migration', 253));
    END IF;
    RETURN v_n;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_reown_legacy_edges_to_signer(integer, uuid[]) FROM PUBLIC;

COMMIT;
