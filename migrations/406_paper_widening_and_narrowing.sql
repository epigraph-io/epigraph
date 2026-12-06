-- 406: a group's paper row follows its claims when they are widened, and a
-- maintenance re-tenant narrows a paper only while no other group relies on it
-- (backlog 34864fb5, items 6 and 7 for papers).
--
-- ===================================================================
-- 0. WHY THIS FILE EXISTS
-- ===================================================================
--
-- 246 gave every `papers` row the tenancy of the ingest that wrote it and left
-- two follow-ups (its header, "NOT changed"; docs/tenancy/papers-tenancy-
-- followup.md section 7):
--
--   * WIDENING. `epigraph_publicize_claims` / `epigraph_share_claims_with_team`
--     move claims, never the group paper that asserts them. Once every claim
--     of a private document is public, its paper row (title, key, authors,
--     ingest stamps) stays the group's, and so do its `asserts` edges onto the
--     now-public claims: a reader of the claims cannot see which document
--     they came from.
--   * NARROWING. 246's visibility guard lets a maintenance session re-tenant a
--     paper row to anything. Nothing stops an operator from privatizing a
--     public paper that other groups' claims, or other groups' edges, still
--     name: those readers would lose the document their claims cite.
--
-- ===================================================================
-- 1. WHAT THIS FILE DOES
-- ===================================================================
--
--   1. THE NARROWING GUARD (item 7). `papers_narrowing_guard`, BEFORE UPDATE
--      OF visibility, owner_group_id, refuses (42501, PTN01) a privileged
--      re-tenant that NARROWS a paper (public to a group, or one group's row
--      to another group) while anything outside the new owner group
--      references it: an edge incident to the paper whose other endpoint is a
--      claim, evidence row, workflow or paper NOT owned by the new owner group
--      (a world-owned public row is everyone's, so it counts), or an edge
--      incident to the paper that is itself owned or co-owned by a real group
--      other than the new owner. The count is
--      `epigraph_paper_foreign_references(paper, new_owner)`, a maintenance-
--      owned definer (so it counts every row whatever the session may read;
--      an invoker count under row security could under-count and admit), with
--      no application EXECUTE. An ordinary session is still refused by 246's
--      two guards, which this one leaves to them (it returns at once for a
--      session that is not a privileged writer, so 246's refusal text is the
--      one an application session sees). Agents, frames and the other
--      untenanted endpoints never count: they carry no group.
--   2. THE WIDENING (item 6). `epigraph_widen_act_papers` (section 4), called
--      once by each act after its claims moved: a GROUP paper of the groups
--      the act moved claims out of, which names one of the act's claims,
--      widens only when nothing it references stays narrower than the target
--      (every claim, evidence row, workflow or paper at the far end of its
--      edges is public, or for a share the team's). Then, when the target
--      scope holds no row of its document key, the row is re-tenanted in
--      place (publicize: public, owner kept; share: owner the team) and the
--      edges on it are re-met with the acts' own rule; when the target scope
--      already holds a row of the key, the paper is kept (`target_row_exists`).
--      A paper with a claim
--      still private stays private: publicizing part of a confidential
--      document does not publish its title. One `paper.widened` security
--      event per act names what was widened and what was kept, and why.
--   3. The two acts re-stated (section 5): 370's bodies plus one statement
--      each, the call of section 4. The outcomes they return are unchanged;
--      an act whose claims no group paper names writes nothing more.
--
-- ===================================================================
-- 2. DEPLOY AND UNDO
-- ===================================================================
--
-- Apply as the maintenance role or a superuser. No binary reads anything this
-- file adds and the acts keep their signatures and outcomes, so either deploy
-- order works.
--
-- PRECONDITION: the two acts must hold 370's bodies (md5 of `prosrc` below);
-- the guard refuses (55000) a re-statement that landed between, rather than
-- silently reverting it.
--
-- Undo: `docs/runbooks/406-undo.sql`.

SET LOCAL lock_timeout = '3s';

-- GUARD: re-state only the bodies this file was written against (370's)
DO $$
DECLARE v_pub text; v_share text;
BEGIN
    SELECT md5(p.prosrc) INTO v_pub FROM pg_catalog.pg_proc p
     WHERE p.oid = 'public.epigraph_publicize_claims(uuid[], text)'::regprocedure;
    SELECT md5(p.prosrc) INTO v_share FROM pg_catalog.pg_proc p
     WHERE p.oid = 'public.epigraph_share_claims_with_team(uuid[], uuid, text)'::regprocedure;
    IF v_pub IS DISTINCT FROM 'deba7e2e4683b737c5a6f21ce3a4bb72'
       OR v_share IS DISTINCT FROM '70f96cfc841096456e53dc6b42939d7f' THEN
        RAISE EXCEPTION '406: epigraph_publicize_claims (prosrc md5 %) or '
                        'epigraph_share_claims_with_team (prosrc md5 %) is not the body 406 '
                        'builds on (370''s). A migration before 406 re-stated it; re-stating '
                        'it here would revert that change. Re-state the MERGED body in the '
                        'later migration', v_pub, v_share
              USING ERRCODE = '55000';
    END IF;
END $$;

-- ===================================================================
-- 3. THE NARROWING GUARD (item 7)
-- ===================================================================

-- What still references `p_paper` from outside `p_owner`: the edges incident
-- to the paper (any relationship, in force or retracted, as either end) whose
-- other endpoint is a tenanted row (claim, evidence, workflow, another paper)
-- not owned by `p_owner`, or which are themselves owned or co-owned by a real
-- group other than `p_owner`. A definer, so row security never hides a
-- reference from the count (an invoker count would under-count and ADMIT).
CREATE OR REPLACE FUNCTION public.epigraph_paper_foreign_references(p_paper uuid, p_owner uuid)
RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    WITH inc AS (
        SELECT e.owner_group_id AS eg, e.co_owner_group_id AS eco,
               CASE WHEN e.source_type = 'paper' AND e.source_id = p_paper
                    THEN e.target_id ELSE e.source_id END AS other_id,
               CASE WHEN e.source_type = 'paper' AND e.source_id = p_paper
                    THEN e.target_type ELSE e.source_type END AS other_type
          FROM public.edges e
         WHERE (e.source_type = 'paper' AND e.source_id = p_paper)
            OR (e.target_type = 'paper' AND e.target_id = p_paper)
    )
    SELECT count(*)
      FROM inc i
      LEFT JOIN public.claims c    ON i.other_type = 'claim'    AND c.id = i.other_id
      LEFT JOIN public.evidence v  ON i.other_type = 'evidence' AND v.id = i.other_id
      LEFT JOIN public.workflows w ON i.other_type = 'workflow' AND w.id = i.other_id
      LEFT JOIN public.papers o    ON i.other_type = 'paper'    AND o.id = i.other_id
                                  AND o.id <> p_paper
     WHERE (i.eg IS NOT NULL
            AND i.eg <> p_owner
            AND i.eg NOT IN ('00000000-0000-0000-0000-000000000000'::uuid,
                             '00000000-0000-0000-0000-00000000dead'::uuid))
        OR (i.eco IS NOT NULL AND i.eco <> p_owner)
        OR COALESCE(c.owner_group_id, v.owner_group_id, w.owner_group_id, o.owner_group_id,
                    p_owner) <> p_owner
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_paper_foreign_references(uuid, uuid) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.epigraph_papers_narrowing_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_refs bigint;
BEGIN
    -- An ordinary session: 246's visibility and owner guards refuse it.
    IF NOT public.epigraph_session_is_privileged_writer() THEN
        RETURN NEW;
    END IF;
    -- Not a narrowing: the row ends public, or stays its own group's.
    IF NEW.visibility::text = 'public'
       OR (OLD.visibility::text = 'group' AND OLD.owner_group_id = NEW.owner_group_id) THEN
        RETURN NEW;
    END IF;
    -- A widening act's in-place re-tenant (section 4) declares itself for
    -- its one statement: a share moves a group's row to the team before the
    -- edges on it are re-met, so their stale owner must not refuse it.
    IF COALESCE(pg_catalog.current_setting('epigraph.paper_widening_act', true) = 'on',
                false) THEN
        RETURN NEW;
    END IF;
    v_refs := public.epigraph_paper_foreign_references(NEW.id, NEW.owner_group_id);
    IF v_refs > 0 THEN
        RAISE EXCEPTION 'PTN01: paper % is referenced by % edge(s) outside group %; a paper is '
                        'narrowed only while no other group''s claim or edge references it',
                        NEW.id, v_refs, NEW.owner_group_id
            USING ERRCODE = '42501',
                  HINT = 'Re-tenant or retract the referencing claims and edges first, or '
                         'leave the paper as it is.';
    END IF;
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_papers_narrowing_guard() FROM PUBLIC;

DROP TRIGGER IF EXISTS papers_narrowing_guard ON public.papers;
CREATE TRIGGER papers_narrowing_guard
    BEFORE UPDATE OF visibility, owner_group_id ON public.papers
    FOR EACH ROW
    WHEN (OLD.visibility IS DISTINCT FROM NEW.visibility
          OR OLD.owner_group_id IS DISTINCT FROM NEW.owner_group_id)
    EXECUTE FUNCTION public.epigraph_papers_narrowing_guard();

-- ===================================================================
-- 4. THE WIDENING (item 6): a group's paper follows its claims
-- ===================================================================

-- Called by the two widening acts (section 5), inside their transaction and
-- after their claims moved, with the act's claims, the groups they moved out
-- of, and the target (NULL: public; else the team). No application EXECUTE:
-- only the acts' maintenance-owned frames call it.
--
-- A paper is a candidate when it is a GROUP row owned by one of `p_from` and
-- names one of `p_claims` (an edge from the paper onto the claim: its
-- `asserts` and `ingested_claim` rows). A candidate WIDENS only when nothing
-- it references stays narrower than the target scope: every claim, evidence
-- row, workflow or other paper at the far end of an edge incident to it is
-- public, or (share) owned by the target team. A document with claims still
-- private keeps its row private, so publicizing part of a confidential
-- document never publishes its title (papers-tenancy-followup.md section 4:
-- "when every claim a paper asserts has been published").
--
-- A widening candidate whose document key has NO row in the target scope is
-- re-tenanted in place (publicize: visibility public, owner kept, as the
-- claims; share: owner the team), under the transaction-local declaration
-- `epigraph.paper_widening_act` that the narrowing guard (section 3) honours
-- for this statement only (a share moves a group row to another group, which
-- the guard would otherwise check against edges not yet re-met). Then the
-- edges incident to the paper that sat on their endpoint meet, or carry a
-- declaration, are re-met with the acts' own rule (206/284: the meet, the
-- writer-scope arm for a both-public edge, `epigraph_edge_declared_meet` for
-- a declared one).
--
-- One `paper.widened` security event per act that had a candidate, naming
-- every paper widened and every paper kept, with why.
CREATE OR REPLACE FUNCTION public.epigraph_widen_act_papers(
    p_claims uuid[], p_from uuid[], p_to_group uuid, p_act text, p_reason text)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_principal uuid := public.epigraph_principal_id();
    v_public boolean := p_to_group IS NULL;
    r record;
    v_target uuid;
    v_meet_edges uuid[];
    v_rows bigint;
    v_rewritten bigint;
    v_edges bigint := 0;
    v_widened uuid[] := ARRAY[]::uuid[];
    v_kept jsonb := '[]'::jsonb;
BEGIN
    IF p_act IS NULL OR p_act NOT IN ('publicize', 'share')
       OR (p_act = 'publicize') <> v_public THEN
        RAISE EXCEPTION 'PTW01: epigraph_widen_act_papers: act % with target % is not a widening '
                        'act''s shape', p_act, p_to_group
            USING ERRCODE = '22023';
    END IF;
    IF p_claims IS NULL OR p_from IS NULL THEN
        RETURN;
    END IF;

    FOR r IN
        SELECT p.id, p.doi, p.owner_group_id
          FROM public.papers p
         WHERE p.visibility::text = 'group'
           AND p.owner_group_id = ANY (p_from)
           AND EXISTS (SELECT 1 FROM public.edges e
                        WHERE e.source_type = 'paper' AND e.source_id = p.id
                          AND e.target_type = 'claim' AND e.target_id = ANY (p_claims))
         ORDER BY p.id
           FOR UPDATE OF p
    LOOP
        -- (a) Nothing the paper references stays narrower than the target.
        IF EXISTS (
            SELECT 1
              FROM public.edges e
              LEFT JOIN public.claims c
                     ON c.id = CASE WHEN e.source_type = 'paper' AND e.source_id = r.id
                                    THEN e.target_id ELSE e.source_id END
                    AND 'claim' = CASE WHEN e.source_type = 'paper' AND e.source_id = r.id
                                       THEN e.target_type ELSE e.source_type END
              LEFT JOIN public.evidence v
                     ON v.id = CASE WHEN e.source_type = 'paper' AND e.source_id = r.id
                                    THEN e.target_id ELSE e.source_id END
                    AND 'evidence' = CASE WHEN e.source_type = 'paper' AND e.source_id = r.id
                                          THEN e.target_type ELSE e.source_type END
              LEFT JOIN public.workflows w
                     ON w.id = CASE WHEN e.source_type = 'paper' AND e.source_id = r.id
                                    THEN e.target_id ELSE e.source_id END
                    AND 'workflow' = CASE WHEN e.source_type = 'paper' AND e.source_id = r.id
                                          THEN e.target_type ELSE e.source_type END
              LEFT JOIN public.papers o
                     ON o.id = CASE WHEN e.source_type = 'paper' AND e.source_id = r.id
                                    THEN e.target_id ELSE e.source_id END
                    AND 'paper' = CASE WHEN e.source_type = 'paper' AND e.source_id = r.id
                                       THEN e.target_type ELSE e.source_type END
                    AND o.id <> r.id
             WHERE ((e.source_type = 'paper' AND e.source_id = r.id)
                    OR (e.target_type = 'paper' AND e.target_id = r.id))
               AND COALESCE(c.visibility, v.visibility, w.visibility, o.visibility) IS NOT NULL
               AND NOT (COALESCE(c.visibility, v.visibility, w.visibility, o.visibility)::text
                            = 'public'
                        OR (NOT v_public
                            AND COALESCE(c.owner_group_id, v.owner_group_id, w.owner_group_id,
                                         o.owner_group_id) = p_to_group))) THEN
            v_kept := v_kept || jsonb_build_array(
                jsonb_build_object('paper_id', r.id, 'why', 'narrower_reference'));
            CONTINUE;
        END IF;

        -- (b) The target scope's row of the same document key.
        v_target := NULL;
        SELECT t.id INTO v_target
          FROM public.papers t
         WHERE t.doi = r.doi AND t.id <> r.id
           AND CASE WHEN v_public THEN t.visibility::text = 'public'
                    ELSE t.visibility::text = 'group' AND t.owner_group_id = p_to_group END
         FOR UPDATE;
        IF v_target IS NOT NULL THEN
            v_kept := v_kept || jsonb_build_array(
                jsonb_build_object('paper_id', r.id, 'why', 'target_row_exists',
                                   'target_paper_id', v_target));
            CONTINUE;
        END IF;

        -- (c) In place. The incident edges on their meet now, or declared
        -- (publicize's selection, over the paper's edges).
        SELECT array_agg(m.id) INTO v_meet_edges
          FROM (
            SELECT e.id, e.visibility, e.owner_group_id, e.co_owner_group_id,
                   e.declared_owner_group_id AS dg,
                   COALESCE(s.v, 'public')::text AS sv,
                   COALESCE(s.g, '00000000-0000-0000-0000-000000000000'::uuid) AS sg,
                   COALESCE(t.v, 'public')::text AS tv,
                   COALESCE(t.g, '00000000-0000-0000-0000-000000000000'::uuid) AS tg,
                   CASE WHEN public.epigraph_edge_writer_scope(e.source_type, e.target_type)
                             AND EXISTS (SELECT 1 FROM public.groups wg
                                          WHERE wg.id = e.writer_group_id)
                        THEN e.writer_group_id END AS wg
              FROM public.edges e
              CROSS JOIN LATERAL public.epigraph_node_tenancy(e.source_id, e.source_type) s
              CROSS JOIN LATERAL public.epigraph_node_tenancy(e.target_id, e.target_type) t
             WHERE (e.source_type = 'paper' AND e.source_id = r.id)
                OR (e.target_type = 'paper' AND e.target_id = r.id)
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

        PERFORM pg_catalog.set_config('epigraph.paper_widening_act', 'on', true);
        IF v_public THEN
            UPDATE public.papers p SET visibility = 'public'
             WHERE p.id = r.id AND p.visibility::text = 'group'
               AND p.owner_group_id = r.owner_group_id;
        ELSE
            UPDATE public.papers p SET owner_group_id = p_to_group
             WHERE p.id = r.id AND p.visibility::text = 'group'
               AND p.owner_group_id = r.owner_group_id;
        END IF;
        GET DIAGNOSTICS v_rows = ROW_COUNT;
        PERFORM pg_catalog.set_config('epigraph.paper_widening_act', '', true);
        IF v_rows <> 1 THEN
            RAISE EXCEPTION 'PTW02: paper % changed while the % ran; nothing was changed, retry',
                            r.id, p_act
                USING ERRCODE = '40001';
        END IF;

        IF v_meet_edges IS NOT NULL THEN
            WITH ep AS (
              SELECT e.id,
                     e.declared_owner_group_id AS dg, e.declared_co_owner_group_id AS dco,
                     COALESCE(s.v, 'public')::text AS sv,
                     COALESCE(s.g, '00000000-0000-0000-0000-000000000000'::uuid) AS sg,
                     COALESCE(t.v, 'public')::text AS tv,
                     COALESCE(t.g, '00000000-0000-0000-0000-000000000000'::uuid) AS tg,
                     CASE WHEN public.epigraph_edge_writer_scope(e.source_type, e.target_type)
                               AND EXISTS (SELECT 1 FROM public.groups wg
                                            WHERE wg.id = e.writer_group_id)
                          THEN e.writer_group_id END AS wg
                FROM public.edges e
                CROSS JOIN LATERAL public.epigraph_node_tenancy(e.source_id, e.source_type) s
                CROSS JOIN LATERAL public.epigraph_node_tenancy(e.target_id, e.target_type) t
               WHERE e.id = ANY (v_meet_edges)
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
              SELECT m.id, d.v, d.g, d.co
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
            SELECT count(*) INTO v_rewritten FROM upd;
            v_edges := v_edges + v_rewritten;
        END IF;
        v_widened := v_widened || r.id;
    END LOOP;

    IF cardinality(v_widened) > 0 OR jsonb_array_length(v_kept) > 0 THEN
        INSERT INTO public.security_events (event_type, agent_id, success, details)
        VALUES ('paper.widened', v_principal, true,
                jsonb_build_object('act', p_act,
                                   'claim_ids', to_jsonb(p_claims),
                                   'from_group_ids', to_jsonb(p_from),
                                   'to_group_id', p_to_group,
                                   'reason', p_reason,
                                   'papers_widened', to_jsonb(v_widened),
                                   'papers_kept', v_kept,
                                   'edges_rewritten', v_edges,
                                   'migration', 406,
                                   'session_user', session_user::text));
    END IF;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_widen_act_papers(uuid[], uuid[], uuid, text, text)
    FROM PUBLIC;

-- ===================================================================
-- 5. THE TWO WIDENING ACTS: 370's bodies plus one statement each
-- ===================================================================
-- Each body below is 370's text with exactly one inserted statement (the
-- call of section 4, after the claims and their edges moved and before the
-- scoped folds are cleared); `paper_widening_406.rs` strips it and compares
-- the md5 with 370's. Disarmed of papers (no group paper names the act's
-- claims) the call writes nothing and each act does what 370's did.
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
    v_human uuid;
    v_operated boolean;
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

    -- Section 1: an operated agent acts on no authority of its own.
    v_human := public.epigraph_human_of(v_principal, false);
    v_operated := v_human IS NOT NULL AND v_human <> v_principal;

    -- Lock what may be acted on before classifying it (206's header: DECIDED
    -- ON THE ROWS IT WRITES).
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
             WHEN c.visibility::text = 'public' THEN 'already_public'
             WHEN NOT EXISTS (SELECT 1 FROM public.epigraph_live_memberships(v_principal) m
                               WHERE m.group_id = c.owner_group_id AND m.role = 'admin')
               THEN 'refused_not_admin'
             WHEN EXISTS (SELECT 1 FROM public.claim_encryption ce WHERE ce.claim_id = c.id)
               THEN 'refused_sealed'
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
               CASE WHEN public.epigraph_edge_writer_scope(e.source_type, e.target_type)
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
                 CASE WHEN public.epigraph_edge_writer_scope(e.source_type, e.target_type)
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

-- ===================================================================
-- 9. OWNERSHIP AND GRANTS
-- ===================================================================
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_paper_foreign_references(uuid, uuid) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_widen_act_papers(uuid[], uuid[], uuid, text, '
                'text) OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_publicize_claims(uuid[], text) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_share_claims_with_team(uuid[], uuid, text) '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 406 definers '
                     'are owned by the migrating role.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'REVOKE EXECUTE ON FUNCTION public.epigraph_paper_foreign_references(uuid, '
                'uuid) FROM epigraph_app';
        EXECUTE 'REVOKE EXECUTE ON FUNCTION public.epigraph_widen_act_papers(uuid[], uuid[], '
                'uuid, text, text) FROM epigraph_app';
    END IF;
END $$;
