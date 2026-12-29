-- ===================================================================
-- 516-undo.sql: take migration 516 (taking back a publication or a share hides the
-- author names it had shown) back out, in ONE transaction, on the migration
-- (superuser) DSN.
--
-- WHAT IT DOES: re-states 455's `epigraph_narrow_claims` byte for byte (`CREATE OR
-- REPLACE` keeps its owner and ACL) and drops 516's triggers and
-- functions, its `security_events` policy and its two columns of `share_settings`.
-- Afterwards a take-back leaves author names as they are, and applied again, 516 takes
-- back only what is opened from then on.
--
-- GUARD: it refuses (55000, nothing changed) unless `epigraph_narrow_claims` holds
-- 516's body or already 455's. Idempotent.
--
-- ORDER: AFTER `570-undo.sql`, `569-undo.sql` and `545-undo.sql`, whose bodies it refuses, and BEFORE `476-undo.sql` (which refuses while 516 stands: the narrowing reads
-- its tables), `475-undo.sql` and `455-undo.sql`. The binaries can stay: their
-- answer then lists no author.
--
-- WHAT IT LEAVES: every record that was hidden, in its group, with its key; the
-- `author.scope_left` and `author.narrowed` audit rows; 516's `_sqlx_migrations`
-- row. Delete it as well if 516 is to be re-applied by `epigraph-migrate`:
--       DELETE FROM _sqlx_migrations WHERE version = 516;
-- A record opened before 516 is applied again is not taken back (516, section 2).
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE v_md5 text;
BEGIN
    SELECT md5(p.prosrc) INTO v_md5 FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_narrow_claims(uuid[], text, text)');
    IF v_md5 IS NULL OR v_md5 NOT IN ('c8f39f660cd2c3c723464f3294e7722e', '20461e32e7b0904e52973dc4fe19cfa5') THEN
        RAISE EXCEPTION '516-undo: epigraph_narrow_claims (prosrc md5 %) is neither 516''s body '
                        'nor 455''s: a later migration re-stated it. Undo that migration first; '
                        'nothing was changed', COALESCE(v_md5, '(absent)')
            USING ERRCODE = '55000';
    END IF;
END $$;

-- 455's body, byte for byte.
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

DROP TRIGGER IF EXISTS agents_scope_left ON public.agents;
DROP FUNCTION IF EXISTS public.epigraph_agent_scope_left();
DROP FUNCTION IF EXISTS public.epigraph_narrow_act_authors(uuid[], uuid[], uuid[], text, text, uuid[]);
DROP FUNCTION IF EXISTS public.epigraph_narrow_act_authors_lock(uuid[], uuid[], uuid[], text);
DROP FUNCTION IF EXISTS public.epigraph_author_opened_affiliations(uuid[], uuid[]);
DROP FUNCTION IF EXISTS public.epigraph_affiliation_still_credited(uuid[], uuid, uuid);
DROP FUNCTION IF EXISTS public.epigraph_author_take_back_candidates(uuid[], uuid[], uuid[], text);
DROP TRIGGER IF EXISTS security_events_narrowing_rehearsal ON public.security_events;
DROP FUNCTION IF EXISTS public.epigraph_narrowing_rehearsal_ends();
DROP FUNCTION IF EXISTS public.epigraph_narrowing_rehearsed();
DROP POLICY IF EXISTS security_events_author_act_privileged ON public.security_events;
ALTER TABLE public.share_settings
    DROP COLUMN IF EXISTS author_events_trusted_from,
    DROP COLUMN IF EXISTS author_events_untrusted;
COMMIT;
