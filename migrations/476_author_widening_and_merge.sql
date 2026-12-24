-- 476: an author node follows its claims and papers on publicize and share,
-- merges into the target scope's node of the same ORCID, and a merge reverts.
-- Backlog 34864fb5 (the author half of what 406 does for papers).
--
-- ===================================================================
-- 1. WHAT IT DOES
--
-- An author node of a private or team ingest lives in its group
-- (`agents.scope_group_id`, 405). The two widening acts move a claim, its
-- evidence and (406) its document; from here they also take the claim's and
-- the document's author nodes along, at the end of
-- `epigraph_widen_act_papers`, in the act's transaction:
--
--   * the target scope already has a node with the same ORCID: the group's
--     node is MERGED into it. The ORCID is the one an ingest recorded in the
--     marker of the node's `authored` edge, never `agents.orcid`, which an
--     agent states about itself;
--   * no such node, but one of the same name: nothing changes, and the match
--     is reported (`name_match`). A name is not an identity;
--   * neither: the node is widened in place.
--
-- An organisation those authors are affiliated with follows after them, in
-- place and never merged, once everything its authors are credited on may be
-- read there: an affiliation does not say which claim it was recorded for.
--
-- A merge moves every edge of the node, keeps the merged row in its group
-- under a retired key, and leaves one `agent_merges` row: the audit, the
-- revert record and the redirect. `epigraph_revert_agent_merge` puts the rows
-- back and records the pair in `agent_kept_distinct`, so no later act joins
-- them again; a person can, by naming both (`epigraph_merge_authors`,
-- `epigraph-operator merge-authors`).
--
-- ===================================================================
-- 2. THREE RULES, ONE PLACE EACH
--
-- Each may be changed by re-stating one small function and nothing else.
--   * WHICH AUTHORS FOLLOW AN ACT: `epigraph_author_widening_candidates`.
--   * WHAT KEEPS AN AUTHOR OUT OF A SHARE:
--     `epigraph_author_narrower_reference`.
--   * WHAT COUNTS AS THE SAME NAME: `epigraph_author_name_matches`.
--
-- ===================================================================
-- 3. WHAT A NODE IS KEPT FOR (`why`)
--
--   principal, organisation   not an author record of the ingest; an
--                             organisation listed as an author itself
--   conflicting_orcid         its edges record two ORCIDs
--   author_replacement        an operator replaced it on a document, and the
--                             replacement names it by id
--   narrower_reference        (share) it also touches work the team cannot read;
--                             an organisation: so does one of its authors
--   kept_distinct             the pair was separated by a revert
--   name_match                see above
--   identity_held             (share) another node of the team has its key
--   declared_edge             an edge of it is declared private to a group
--                             that the move leaves no room for (470)
--   identity_link_conflict    the two nodes are linked to different people (371)
--   edge_conflict             a unique rule on edges refuses the move
--
-- ===================================================================
-- 4. LOCKS
--
-- The ingest's own lock per identity (`epigraph:ingest-author:<scope>:...`),
-- all of an act's in byte order, then the nodes in id order, then what those
-- hold is read again. An ingest that is creating the target scope's node for
-- the same identity is waited for. The act holds its claims' and papers' row
-- locks by then: against an ingest writing the same claims PostgreSQL may
-- roll one side back (40P01), which can be retried.
--
-- ===================================================================
-- 5. SETTINGS (transaction-local)
--
--   epigraph.author_widening_act     `<xact id>:<agent id>` while a node's
--                                    scope or scoped key is changed here
--   epigraph.author_widening_report  the act's answer: a JSON list of
--                                    {agent_id, outcome, why, other_agent_id}.
--                                    `other_agent_id` only when the session may
--                                    read that node
--
-- DEPLOY ORDER: before the binary (`get_agent` calls
-- `epigraph_agent_merged_into`).
-- UNDO: docs/runbooks/476-undo.sql, after the binary is rolled back and
-- before the undos of 475, 470, 456, 455 and 406.
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE v_src text;
BEGIN
    SELECT p.prosrc INTO v_src FROM pg_catalog.pg_proc p
     WHERE p.oid = pg_catalog.to_regprocedure(
        'public.epigraph_widen_act_papers(uuid[], uuid[], uuid, text, text)');
    IF v_src IS NULL OR pg_catalog.md5(v_src) <> 'b3d09bdaa2877f37bcd445eb1f7eb615' THEN
        RAISE EXCEPTION '476: epigraph_widen_act_papers is absent or its body is not the one this '
                        'migration was written over; nothing was changed'
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===================================================================
-- A. THE TWO TABLES
-- ===================================================================
-- Operator state, as 406's `paper_merges`: ids and field names only, no row
-- security, no privilege for PUBLIC or the application role.
CREATE TABLE public.agent_merges (
    id                      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    act                     text NOT NULL
        CONSTRAINT agent_merges_act_check CHECK (act IN ('publicize', 'share', 'named')),
    basis                   text NOT NULL
        CONSTRAINT agent_merges_basis_check CHECK (basis IN ('orcid', 'named')),
    merged_agent_id         uuid NOT NULL REFERENCES public.agents (id) ON DELETE RESTRICT,
    merged_into             uuid NOT NULL REFERENCES public.agents (id) ON DELETE RESTRICT,
    orcid                   text,
    old_scoped_name_key     bytea NOT NULL,
    retired_scoped_name_key bytea NOT NULL,
    from_group_id           uuid NOT NULL,
    to_group_id             uuid,
    principal_id            uuid,
    reason                  text NOT NULL,
    moved_edges             jsonb NOT NULL,
    closed_edges            jsonb NOT NULL,
    retired_edges           jsonb NOT NULL,
    rewritten_records       jsonb NOT NULL,
    moved_identity_links    jsonb NOT NULL,
    disagreements           jsonb NOT NULL,
    merged_at               timestamptz NOT NULL DEFAULT now(),
    actor                   text NOT NULL DEFAULT session_user,
    reverted_at             timestamptz,
    reverted_by             text,
    revert_reason           text,
    revert_report           jsonb,
    CONSTRAINT agent_merges_not_self CHECK (merged_agent_id <> merged_into)
);
COMMENT ON TABLE public.agent_merges IS
    'Migration 476: one row per merge of a group''s author node into another node: the audit, '
    'the revert record (epigraph_revert_agent_merge) and the redirect '
    '(epigraph_agent_merged_into). Ids and field names only. Maintenance and its definers only.';
CREATE UNIQUE INDEX agent_merges_live_merged
    ON public.agent_merges (merged_agent_id) WHERE reverted_at IS NULL;
CREATE INDEX agent_merges_merged_into ON public.agent_merges (merged_into);

CREATE TABLE public.agent_kept_distinct (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    agent_low      uuid NOT NULL REFERENCES public.agents (id) ON DELETE RESTRICT,
    agent_high     uuid NOT NULL REFERENCES public.agents (id) ON DELETE RESTRICT,
    from_merge     uuid NOT NULL REFERENCES public.agent_merges (id) ON DELETE RESTRICT,
    reason         text NOT NULL,
    decided_by     text NOT NULL DEFAULT session_user,
    decided_at     timestamptz NOT NULL DEFAULT now(),
    ended_at       timestamptz,
    ended_by_merge uuid REFERENCES public.agent_merges (id) ON DELETE RESTRICT,
    CONSTRAINT agent_kept_distinct_ordered CHECK (agent_low < agent_high)
);
COMMENT ON TABLE public.agent_kept_distinct IS
    'Migration 476: two author nodes a revert separated. While a row is current (ended_at IS '
    'NULL) no widening act merges the two, nor anything that has absorbed them; a merge naming '
    'both ends it (epigraph_merge_authors). Maintenance and its definers only.';
CREATE UNIQUE INDEX agent_kept_distinct_current
    ON public.agent_kept_distinct (agent_low, agent_high) WHERE ended_at IS NULL;
CREATE INDEX agent_kept_distinct_high
    ON public.agent_kept_distinct (agent_high) WHERE ended_at IS NULL;

REVOKE ALL ON public.agent_merges, public.agent_kept_distinct FROM PUBLIC;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'REVOKE ALL ON public.agent_merges, public.agent_kept_distinct FROM epigraph_app';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'GRANT SELECT, INSERT, UPDATE ON public.agent_merges, public.agent_kept_distinct '
                'TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; agent_merges and '
                     'agent_kept_distinct are readable by their owner only.';
    END IF;
END $$;

-- ===================================================================
-- B. THE THREE RULES (header, section 2)
-- ===================================================================
-- Every helper below is SECURITY INVOKER with EXECUTE revoked: it runs inside
-- the maintenance-owned frames of section D and nowhere else.

-- WHICH AUTHORS FOLLOW AN ACT. The author nodes of the groups the act's claims
-- left that assert one of the claims, or are listed on a document that was
-- widened or merged with them. The first arm takes the author of a published
-- claim along even while the document stays private. `affiliated`: an
-- organisation of those groups that one of these authors, or anyone credited on
-- one of the claims, is affiliated with.
CREATE FUNCTION public.epigraph_author_widening_candidates(
    p_claims uuid[], p_papers uuid[], p_from uuid[])
RETURNS TABLE (agent_id uuid, affiliated boolean)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    WITH author AS (
        SELECT a.id FROM public.agents a
         WHERE a.scope_group_id = ANY (p_from)
           AND a.id IN (
                SELECT e.source_id FROM public.edges e
                 WHERE e.source_type = 'agent' AND e.relationship = 'asserts'
                   AND e.target_type = 'claim' AND e.target_id = ANY (p_claims)
                   AND (e.valid_to IS NULL OR e.valid_to > now())
                UNION
                SELECT e.source_id FROM public.edges e
                 WHERE e.source_type = 'agent' AND e.relationship = 'authored'
                   AND e.target_type = 'paper' AND e.target_id = ANY (p_papers)
                   AND (e.valid_to IS NULL OR e.valid_to > now()))
    ), credited AS (
        SELECT author.id FROM author
        UNION
        SELECT e.source_id FROM public.edges e
         WHERE e.source_type = 'agent' AND lower(e.relationship) = 'authored'
           AND e.target_type = 'claim' AND e.target_id = ANY (p_claims)
           AND (e.valid_to IS NULL OR e.valid_to > now())
        UNION
        SELECT e.target_id FROM public.edges e
         WHERE e.target_type = 'agent' AND lower(e.relationship) = 'attributed_to'
           AND e.source_type = 'claim' AND e.source_id = ANY (p_claims)
           AND (e.valid_to IS NULL OR e.valid_to > now())
    )
    SELECT author.id, false FROM author
    UNION ALL
    SELECT o.id, true FROM public.agents o
     WHERE o.scope_group_id = ANY (p_from)
       AND ('organization' = ANY (o.labels) OR o.display_name LIKE 'org:%')
       AND o.id NOT IN (SELECT author.id FROM author)
       AND o.id IN (SELECT e.target_id FROM public.edges e
                     WHERE e.source_type = 'agent' AND e.target_type = 'agent'
                       AND lower(e.relationship) = 'affiliated_with'
                       AND e.source_id IN (SELECT credited.id FROM credited)
                       AND (e.valid_to IS NULL OR e.valid_to > now()))
$$;

-- WHAT KEEPS AN AUTHOR OUT OF A SHARE. Anything at the far end of one of its
-- edges that the team could not read: the group keeps its author. An
-- organisation it is affiliated with does not count, being no work of its. A
-- publicize (`p_to_group` NULL) has no such case, for a private row's edge
-- stays private.
-- An ORGANISATION is asked on both acts, after the authors moved: everyone
-- affiliated with it must be readable in the target, and so must every claim
-- and document they are credited on.
CREATE FUNCTION public.epigraph_author_narrower_reference(p_agent uuid, p_to_group uuid)
RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    WITH far AS (
        SELECT e.target_id AS id, e.target_type AS type, lower(e.relationship) AS rel
          FROM public.edges e WHERE e.source_type = 'agent' AND e.source_id = p_agent
        UNION
        SELECT e.source_id, e.source_type, lower(e.relationship)
          FROM public.edges e WHERE e.target_type = 'agent' AND e.target_id = p_agent
    ), org AS (
        SELECT a.id FROM public.agents a
         WHERE a.id IN (SELECT far.id FROM far WHERE far.type = 'agent' UNION ALL SELECT p_agent)
           AND ('organization' = ANY (a.labels) OR a.display_name LIKE 'org:%')
    ), asked AS (
        SELECT far.id, far.type FROM far
         WHERE EXISTS (SELECT 1 FROM org WHERE org.id = p_agent)
            OR (p_to_group IS NOT NULL
                AND NOT (far.rel = 'affiliated_with' AND far.type = 'agent'
                         AND EXISTS (SELECT 1 FROM org WHERE org.id = far.id)))
        UNION
        SELECT CASE WHEN e.source_id = far.id AND e.source_type = 'agent'
                    THEN e.target_id ELSE e.source_id END,
               CASE WHEN e.source_id = far.id AND e.source_type = 'agent'
                    THEN e.target_type ELSE e.source_type END
          FROM far
          JOIN public.edges e ON (e.source_type = 'agent' AND e.source_id = far.id
                                  AND e.target_type IN ('claim', 'paper'))
                              OR (e.target_type = 'agent' AND e.target_id = far.id
                                  AND e.source_type IN ('claim', 'paper'))
         WHERE far.type = 'agent' AND far.rel = 'affiliated_with'
           AND EXISTS (SELECT 1 FROM org WHERE org.id = p_agent)
           AND lower(e.relationship) IN ('asserts', 'authored', 'attributed_to')
    )
    SELECT EXISTS (
        SELECT 1 FROM asked
          CROSS JOIN LATERAL public.epigraph_node_tenancy(asked.id, asked.type) t
         WHERE t.v = 'group' AND t.g IS DISTINCT FROM p_to_group)
$$;

-- WHAT COUNTS AS THE SAME NAME. For each of `p_agents`, a node of the target
-- scope with the same name, spelled as the ingest compares names
-- (`epigraph_author_name_key`), whether or not either has an ORCID. A match
-- changes nothing: the act leaves both nodes as they are and reports it. An
-- organisation is compared with organisations only.
CREATE FUNCTION public.epigraph_author_name_key(p_name text)
RETURNS text
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT CASE WHEN k.k ~ '[[:alnum:]]' THEN k.k ELSE lower(btrim(p_name)) END
      FROM (SELECT regexp_replace(
                       regexp_replace(lower(btrim(p_name)), '\s+', '_', 'g'),
                       '[\x01-\x2c\x2e\x2f\x3a-\x5e\x60\x7b-\x7f]', '', 'g') AS k) k
$$;
CREATE FUNCTION public.epigraph_author_name_matches(p_agents uuid[], p_to_group uuid)
RETURNS TABLE (agent_id uuid, other_agent_id uuid)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT DISTINCT ON (n.id) n.id, o.id
      FROM (SELECT a.id, public.epigraph_author_name_key(a.display_name) AS k,
                   'organization' = ANY (a.labels) OR COALESCE(a.display_name LIKE 'org:%', false)
                       AS org
              FROM public.agents a WHERE a.id = ANY (p_agents)) n
      JOIN (SELECT a.id, a.created_at, public.epigraph_author_name_key(a.display_name) AS k,
                   'organization' = ANY (a.labels) OR COALESCE(a.display_name LIKE 'org:%', false)
                       AS org
              FROM public.agents a
             WHERE a.scope_group_id IS NOT DISTINCT FROM p_to_group
               AND a.key_kind = 'seed-derived' AND a.agent_type IS DISTINCT FROM 'role'
               AND NOT (a.id = ANY (p_agents))) o ON o.k = n.k AND o.org = n.org
     WHERE NOT EXISTS (SELECT 1 FROM public.agent_merges m
                        WHERE m.merged_agent_id = o.id AND m.reverted_at IS NULL)
     ORDER BY n.id, o.created_at, o.id
$$;

-- ===================================================================
-- C. HELPERS
-- ===================================================================
-- The ORCIDs an ingest recorded on the node's authorships, in force or not: a
-- retracted authorship says the node did not write that paper, not that it is
-- somebody else.
CREATE FUNCTION public.epigraph_author_recorded_orcids(p_agent uuid)
RETURNS text[]
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT COALESCE(array_agg(DISTINCT x.o ORDER BY x.o), ARRAY[]::text[])
      FROM (SELECT e.properties -> 'ingest_written' ->> 'author_orcid' AS o
              FROM public.edges e
             WHERE e.source_type = 'agent' AND e.source_id = p_agent
               AND e.relationship = 'authored' AND e.target_type = 'paper') x
     WHERE x.o IS NOT NULL
$$;

-- Why a node is no author record to move or merge, or NULL (header, section 3).
CREATE FUNCTION public.epigraph_author_hold(p_agent uuid)
RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT CASE
        WHEN a.agent_type = 'role' OR a.key_kind <> 'seed-derived'
          OR EXISTS (SELECT 1 FROM public.system_agents s WHERE s.agent_id = a.id)
          OR EXISTS (SELECT 1 FROM public.role_agents ra WHERE ra.agent_id = a.id)
          OR EXISTS (SELECT 1 FROM public.oauth_clients o WHERE o.agent_id = a.id)
          OR EXISTS (SELECT 1 FROM public.operator_links l
                      WHERE a.id IN (l.agent_id, l.operator_id))
          OR EXISTS (SELECT 1 FROM public.group_memberships m WHERE m.agent_id = a.id)
          OR EXISTS (SELECT 1 FROM public.agent_prompt_snapshots ps WHERE ps.agent_id = a.id)
          OR EXISTS (SELECT 1 FROM public.claims c WHERE c.agent_id = a.id)
          OR EXISTS (SELECT 1 FROM public.claims c WHERE c.signer_id = a.id)
          OR EXISTS (SELECT 1 FROM public.evidence v WHERE v.signer_id = a.id)
            THEN 'principal'
        WHEN 'organization' = ANY (a.labels) OR a.display_name LIKE 'org:%'
            THEN 'organisation'
        WHEN cardinality(public.epigraph_author_recorded_orcids(a.id)) > 1
            THEN 'conflicting_orcid'
        END
      FROM public.agents a WHERE a.id = p_agent
$$;

-- Whether an operator's author replacement on one of the node's documents
-- names it by id: that record would no longer point at it after a merge, and
-- a later ingest could credit the removed author again.
CREATE FUNCTION public.epigraph_author_is_replaced(p_agent uuid)
RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (
        SELECT 1 FROM public.edges e
          JOIN public.edges r ON r.target_id = e.target_id AND r.target_type = 'paper'
                             AND r.source_type = 'agent'
                             AND r.properties ->> 'replaces_author' = p_agent::text
         WHERE e.source_type = 'agent' AND e.source_id = p_agent AND e.target_type = 'paper')
$$;

-- The node and everything merged into it, at any depth.
CREATE FUNCTION public.epigraph_agent_absorbed(p_agent uuid)
RETURNS TABLE (agent_id uuid)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    WITH RECURSIVE w(id) AS (
        SELECT p_agent
        UNION
        SELECT m.merged_agent_id FROM w
          JOIN public.agent_merges m ON m.merged_into = w.id AND m.reverted_at IS NULL)
    SELECT w.id FROM w
$$;

-- Whether a current mark keeps the two apart, counting what each has absorbed:
-- a pair is not joined through a third node either.
CREATE FUNCTION public.epigraph_agents_kept_distinct(a uuid, b uuid)
RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (
        SELECT 1 FROM public.agent_kept_distinct k
         WHERE k.ended_at IS NULL
           AND ((k.agent_low IN (SELECT x.agent_id FROM public.epigraph_agent_absorbed(a) x)
                 AND k.agent_high IN (SELECT x.agent_id FROM public.epigraph_agent_absorbed(b) x))
             OR (k.agent_low IN (SELECT x.agent_id FROM public.epigraph_agent_absorbed(b) x)
                 AND k.agent_high IN (SELECT x.agent_id FROM public.epigraph_agent_absorbed(a) x))))
$$;

-- `p_ids` that sit on their endpoint meet now, or carry a declaration: what
-- the acts re-meet after a move (406's selection).
CREATE FUNCTION public.epigraph_author_edges_on_meet(p_agent uuid)
RETURNS uuid[]
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT COALESCE(array_agg(m.id), ARRAY[]::uuid[])
      FROM (SELECT e.id, e.visibility, e.owner_group_id, e.co_owner_group_id,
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
             WHERE (e.source_type = 'agent' AND e.source_id = p_agent)
                OR (e.target_type = 'agent' AND e.target_id = p_agent)) m
     WHERE m.dg IS NOT NULL
        OR (m.visibility::text, m.owner_group_id, m.co_owner_group_id) IS NOT DISTINCT FROM (
             CASE WHEN m.sv = 'public' AND m.tv = 'public' THEN 'public' ELSE 'group' END,
             CASE WHEN m.sv = 'public' AND m.tv = 'public'
                       THEN COALESCE(m.wg, '00000000-0000-0000-0000-000000000000'::uuid)
                  WHEN m.sv = 'public' THEN m.tg
                  ELSE m.sg END,
             CASE WHEN m.sv = 'group' AND m.tv = 'group' AND m.sg <> m.tg
                       THEN m.tg ELSE NULL END)
$$;

-- Whether both ends of an edge exist: `edges_validate_refs` refuses every
-- update of one whose end is gone (470's follower skips it as well). Its path
-- names `public`, which 001's validator needs.
CREATE FUNCTION public.epigraph_author_edge_ends_exist(p_edge uuid)
RETURNS boolean
LANGUAGE sql STABLE SET search_path = public, pg_temp AS $$
    SELECT public.validate_edge_reference(e.source_id, e.source_type)
       AND public.validate_edge_reference(e.target_id, e.target_type)
      FROM public.edges e WHERE e.id = p_edge
$$;

-- The acts' re-meet (406, step (e)).
CREATE FUNCTION public.epigraph_author_edges_remeet(p_edges uuid[])
RETURNS bigint
LANGUAGE sql VOLATILE SET search_path = pg_catalog, pg_temp AS $$
    WITH ep AS (
      SELECT e.id, e.declared_owner_group_id AS dg, e.declared_co_owner_group_id AS dco,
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
       WHERE e.id = ANY (p_edges) AND public.epigraph_author_edge_ends_exist(e.id)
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
         SET visibility = d.v, owner_group_id = d.g, co_owner_group_id = d.co
        FROM decided d
       WHERE d.id = e.id AND d.g IS NOT NULL
         AND (e.visibility, e.owner_group_id, e.co_owner_group_id)
             IS DISTINCT FROM (d.v, d.g, d.co)
      RETURNING e.id)
    SELECT count(*) FROM upd
$$;

-- One statement that changes a node's scope or scoped key, declared.
CREATE FUNCTION public.epigraph_author_set_scope(p_agent uuid, p_scope uuid, p_key bytea)
RETURNS void
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_rows bigint;
BEGIN
    PERFORM pg_catalog.set_config('epigraph.author_widening_act',
                                  pg_catalog.pg_current_xact_id()::text || ':' || p_agent::text,
                                  true);
    UPDATE public.agents a SET scope_group_id = p_scope, scoped_name_key = p_key
     WHERE a.id = p_agent AND a.scope_group_id IS NOT NULL;
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    PERFORM pg_catalog.set_config('epigraph.author_widening_act', '', true);
    IF v_rows <> 1 THEN
        RAISE EXCEPTION 'AGM12: author node % changed while the act ran; nothing was changed, '
                        'retry', p_agent
            USING ERRCODE = '40001';
    END IF;
END $$;

-- The merge both ways in use: the acts' (`publicize`, `share`) and a person's
-- (`named`). The caller has decided the pair and holds both rows.
CREATE FUNCTION public.epigraph_merge_author_node(
    p_merged uuid, p_into uuid, p_act text, p_basis text, p_orcid text, p_to_group uuid,
    p_reason text)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_principal uuid := public.epigraph_principal_id();
    v_from uuid;
    v_key bytea;
    v_retired bytea := sha256(convert_to('epigraph:merged-author:' || p_merged::text, 'UTF8'));
    v_meet uuid[];
    v_self uuid[];
    v_ids uuid[];
    v_old jsonb;
    v_moved jsonb;
    v_closed jsonb;
    v_retired_edges jsonb;
    v_records jsonb;
    v_links jsonb := '[]'::jsonb;
    v_dis jsonb;
    v_link record;
    v_human uuid;
    v_new uuid;
    v_merge uuid;
BEGIN
    SELECT a.scope_group_id, a.scoped_name_key INTO v_from, v_key
      FROM public.agents a WHERE a.id = p_merged;
    v_meet := public.epigraph_author_edges_on_meet(p_merged);

    -- An edge between the two would join the survivor to itself: retired where
    -- it is, and recorded.
    SELECT COALESCE(array_agg(e.id), ARRAY[]::uuid[]) INTO v_self
      FROM public.edges e
     WHERE e.source_type = 'agent' AND e.target_type = 'agent'
       AND ((e.source_id = p_merged AND e.target_id = p_into)
         OR (e.source_id = p_into AND e.target_id = p_merged));
    WITH was AS (
        SELECT e.id, e.valid_to FROM public.edges e
         WHERE e.id = ANY (v_self) AND (e.valid_to IS NULL OR e.valid_to > now())
         ORDER BY e.id FOR UPDATE
    ), cl AS (
        UPDATE public.edges e
           SET valid_to = CASE WHEN e.valid_from >= now()
                               THEN e.valid_from + interval '1 microsecond' ELSE now() END
          FROM was WHERE e.id = was.id
        RETURNING e.id, was.valid_to AS prior, e.valid_to
    )
    SELECT COALESCE(jsonb_object_agg(cl.id::text, jsonb_build_object(
                        'prior_valid_to', cl.prior, 'valid_to', cl.valid_to)), '{}'::jsonb)
      INTO v_retired_edges FROM cl;

    -- What each edge was, for the revert. A signature stays on the edge: 117
    -- keeps it where a privileged frame records where an assertion moved. An
    -- edge whose other end is gone refuses every update and stays where it is.
    SELECT COALESCE(jsonb_object_agg(o.id::text, o.was), '{}'::jsonb),
           COALESCE(array_agg(o.id), ARRAY[]::uuid[])
      INTO v_old, v_ids
      FROM (SELECT e.id, jsonb_strip_nulls(jsonb_build_object(
                       'end', CASE WHEN e.source_type = 'agent' AND e.source_id = p_merged
                                   THEN 'source' ELSE 'target' END,
                       'relationship', e.relationship,
                       'visibility', e.visibility, 'owner', e.owner_group_id,
                       'co_owner', e.co_owner_group_id)) AS was
              FROM public.edges e
             WHERE ((e.source_type = 'agent' AND e.source_id = p_merged)
                 OR (e.target_type = 'agent' AND e.target_id = p_merged))
               AND NOT (e.id = ANY (v_self))
               AND public.epigraph_author_edge_ends_exist(e.id)
             ORDER BY e.id FOR UPDATE) o;

    -- Every edge, whatever its relationship and whether or not in force, under
    -- the ingest's declaration so each keeps its ingest marker.
    PERFORM pg_catalog.set_config('epigraph.ingest_written_edge', 'on', true);
    UPDATE public.edges e
       SET source_id = CASE WHEN e.source_type = 'agent' AND e.source_id = p_merged
                            THEN p_into ELSE e.source_id END,
           target_id = CASE WHEN e.target_type = 'agent' AND e.target_id = p_merged
                            THEN p_into ELSE e.target_id END
     WHERE e.id = ANY (v_ids);
    PERFORM pg_catalog.set_config('epigraph.ingest_written_edge', '', true);
    IF p_act <> 'named' THEN
        PERFORM public.epigraph_author_edges_remeet(
            ARRAY(SELECT unnest(v_meet) INTERSECT SELECT unnest(v_ids)));
    ELSIF EXISTS (
        -- A person's merge widens nothing.
        SELECT 1 FROM public.edges e
         WHERE e.id = ANY (v_ids) AND v_old -> e.id::text ->> 'visibility' = 'group'
           AND (e.visibility::text = 'public'
                OR EXISTS (SELECT 1 FROM unnest(ARRAY[e.owner_group_id, e.co_owner_group_id]) g
                            WHERE g IS NOT NULL
                              AND g <> '00000000-0000-0000-0000-00000000dead'::uuid
                              AND g::text IS DISTINCT FROM (v_old -> e.id::text ->> 'owner')
                              AND g::text IS DISTINCT FROM (v_old -> e.id::text ->> 'co_owner')))) THEN
        RAISE EXCEPTION 'AGM10: merging author node % into % would let someone read an edge they '
                        'cannot read now; publicize or share the work instead; nothing was changed',
                        p_merged, p_into
            USING ERRCODE = '42501';
    END IF;

    -- The ingest records of the node's documents name their authors by id. The
    -- survivor takes the node's place in each, once; a signature covers the
    -- list, so it goes, and is kept for the revert.
    PERFORM pg_catalog.set_config('epigraph.ingest_record_edge', 'on', true);
    WITH docs AS (
        SELECT DISTINCT e.target_id AS id FROM public.edges e
         WHERE e.id = ANY (v_ids) AND e.source_id = p_into AND e.source_type = 'agent'
           AND e.target_type = 'paper'
    ), rec AS (
        SELECT r.id, r.properties -> 'ingest_authors' AS was, r.signature, r.signer_id,
               r.content_hash
          FROM public.edges r
         WHERE r.source_type = 'paper' AND r.source_id IN (SELECT docs.id FROM docs)
           AND r.relationship = 'ingested_claim'
           AND r.properties -> 'ingest_authors' ? p_merged::text
           AND public.epigraph_author_edge_ends_exist(r.id)
         ORDER BY r.id FOR UPDATE
    ), upd AS (
        UPDATE public.edges r
           SET properties = jsonb_set(r.properties, '{ingest_authors}', (
                   SELECT jsonb_agg(y.v ORDER BY y.n)
                     FROM (SELECT x.v, min(x.n) AS n
                             FROM (SELECT CASE WHEN j.v = p_merged::text THEN p_into::text
                                               ELSE j.v END AS v, j.n
                                     FROM jsonb_array_elements_text(rec.was)
                                          WITH ORDINALITY AS j(v, n)) x
                            GROUP BY x.v) y)),
               signature = NULL, signer_id = NULL, content_hash = NULL
          FROM rec WHERE r.id = rec.id
        RETURNING r.id, rec.was, r.properties -> 'ingest_authors' AS now_, rec.signature,
                  rec.signer_id, rec.content_hash
    )
    SELECT COALESCE(jsonb_object_agg(u.id::text, jsonb_strip_nulls(jsonb_build_object(
               'was', u.was, 'now', u.now_, 'signature', encode(u.signature, 'hex'),
               'signer', u.signer_id, 'content_hash', encode(u.content_hash, 'hex')))),
               '{}'::jsonb)
      INTO v_records FROM upd u;
    PERFORM pg_catalog.set_config('epigraph.ingest_record_edge', '', true);

    SELECT COALESCE(jsonb_object_agg(e.id::text, (v_old -> e.id::text) || jsonb_build_object(
               'now', jsonb_build_object('visibility', e.visibility, 'owner', e.owner_group_id,
                                         'co_owner', e.co_owner_group_id))), '{}'::jsonb)
      INTO v_moved FROM public.edges e WHERE e.id = ANY (v_ids);

    -- A moved edge stating a fact the survivor already held is closed (406's
    -- rule), unless it says more: that it replaced an author, or that the
    -- author has confirmed what the survivor's edge still awaits.
    WITH par AS (
        SELECT m.id, m.valid_to AS prior
          FROM public.edges m
         WHERE m.id = ANY (v_ids) AND (m.valid_to IS NULL OR m.valid_to > now())
           AND NOT COALESCE(m.properties ? 'replaces_author', false)
           AND EXISTS (
               SELECT 1 FROM public.edges c
                WHERE NOT (c.id = ANY (v_ids)) AND c.relationship = m.relationship
                  AND (c.valid_to IS NULL OR c.valid_to > now())
                  AND c.source_id = m.source_id AND c.source_type = m.source_type
                  AND c.target_id = m.target_id AND c.target_type = m.target_type
                  AND COALESCE(c.properties -> 'ingest_written' ->> 'by',
                               (SELECT min(substr(l, 28)) FROM unnest(c.labels) l
                                 WHERE l LIKE 'epigraph:ingest_written_by:%'))
                      IS NOT DISTINCT FROM
                      COALESCE(m.properties -> 'ingest_written' ->> 'by',
                               (SELECT min(substr(l, 28)) FROM unnest(m.labels) l
                                 WHERE l LIKE 'epigraph:ingest_written_by:%'))
                  AND (c.properties ->> 'ingested_by')
                      IS NOT DISTINCT FROM (m.properties ->> 'ingested_by')
                  AND (c.properties ->> 'pending_countersign')
                      IS NOT DISTINCT FROM (m.properties ->> 'pending_countersign')
                  AND c.visibility = m.visibility
                  AND c.owner_group_id IS NOT DISTINCT FROM m.owner_group_id
                  AND c.co_owner_group_id IS NOT DISTINCT FROM m.co_owner_group_id)
         ORDER BY m.id FOR UPDATE
    ), cl AS (
        UPDATE public.edges e
           SET valid_to = CASE WHEN e.valid_from >= now()
                               THEN e.valid_from + interval '1 microsecond' ELSE now() END
          FROM par WHERE e.id = par.id
        RETURNING e.id, par.prior, e.valid_to
    )
    SELECT COALESCE(jsonb_object_agg(cl.id::text, jsonb_build_object(
                        'prior_valid_to', cl.prior, 'valid_to', cl.valid_to)), '{}'::jsonb)
      INTO v_closed FROM cl;

    -- 371's link to a person goes with the author record. A link only ever ends
    -- (AIL09), so the survivor gets one of its own.
    SELECT l.id, l.human_agent_id, l.approved_by, l.reason INTO v_link
      FROM public.agent_identity_links l
     WHERE l.ingest_agent_id = p_merged AND l.revoked_at IS NULL FOR UPDATE;
    IF FOUND THEN
        SELECT l.human_agent_id INTO v_human FROM public.agent_identity_links l
         WHERE l.ingest_agent_id = p_into AND l.revoked_at IS NULL;
        IF FOUND AND v_human <> v_link.human_agent_id THEN
            RAISE EXCEPTION 'AGM09: author nodes % and % are linked to two different people; end '
                            'one link first; nothing was changed', p_merged, p_into
                USING ERRCODE = '55000';
        ELSIF v_human IS NULL AND v_link.human_agent_id <> p_into THEN
            UPDATE public.agent_identity_links l
               SET revoked_at = now(), revoked_by = COALESCE(v_principal, v_link.approved_by),
                   revoke_reason = 'author node merged into ' || p_into::text
             WHERE l.id = v_link.id;
            INSERT INTO public.agent_identity_links
                (ingest_agent_id, human_agent_id, approved_by, reason)
            VALUES (p_into, v_link.human_agent_id, v_link.approved_by, v_link.reason)
            RETURNING id INTO v_new;
            v_links := jsonb_build_array(jsonb_build_object('old', v_link.id, 'new', v_new));
        END IF;
    END IF;

    -- Which fields of the two rows differ, by name: never the values.
    SELECT COALESCE(jsonb_agg(f.f ORDER BY f.f), '[]'::jsonb) INTO v_dis
      FROM public.agents m, public.agents s,
           unnest(ARRAY['display_name', 'orcid', 'ror_id', 'labels', 'properties']) AS f(f)
     WHERE m.id = p_merged AND s.id = p_into
       AND to_jsonb(m) -> f.f IS DISTINCT FROM to_jsonb(s) -> f.f;

    -- The row stays in its group under a key no ingest derives, so the group's
    -- next ingest of this author makes a node of its own.
    PERFORM public.epigraph_author_set_scope(p_merged, v_from, v_retired);

    INSERT INTO public.agent_merges
        (act, basis, merged_agent_id, merged_into, orcid, old_scoped_name_key,
         retired_scoped_name_key, from_group_id, to_group_id, principal_id, reason, moved_edges,
         closed_edges, retired_edges, rewritten_records, moved_identity_links, disagreements)
    VALUES (p_act, p_basis, p_merged, p_into, p_orcid, v_key, v_retired, v_from, p_to_group,
            v_principal, p_reason, v_moved, v_closed, v_retired_edges, v_records, v_links, v_dis)
    RETURNING id INTO v_merge;
    RETURN v_merge;
END $$;

-- ===================================================================
-- D. THE AUTHOR STEP OF THE TWO ACTS
-- ===================================================================
-- Called at the end of `epigraph_widen_act_papers` with the act's claims, the
-- documents that were widened or merged with them (a merge: the survivor), the
-- groups the claims left, and the target (NULL: public).
CREATE FUNCTION public.epigraph_widen_act_authors(
    p_claims uuid[], p_papers uuid[], p_from uuid[], p_to_group uuid, p_act text, p_reason text)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_principal uuid := public.epigraph_principal_id();
    v_public boolean := p_to_group IS NULL;
    v_scope text := COALESCE(p_to_group::text, 'public');
    v_groups uuid[] := COALESCE(public.epigraph_session_groups(), ARRAY[]::uuid[]);
    v_bypass boolean := public.epigraph_bypass();
    v_lock text;
    v_ids uuid[];          -- authors first, then the organisations
    v_affiliated uuid[];   -- the organisations
    v_id uuid;
    r record;
    v_orcids text[];
    v_orcid text;
    v_holders jsonb;       -- [{orcid, agent_id}], oldest node first
    v_names jsonb;         -- {agent_id: same-named node}
    v_new_names jsonb := '{}'::jsonb;
    v_name text;
    v_why text;
    v_other uuid;
    v_merge uuid;
    v_meet uuid[];
    v_edges bigint := 0;
    v_out jsonb := '[]'::jsonb;
BEGIN
    IF p_act IS NULL OR p_act NOT IN ('publicize', 'share')
       OR (p_act = 'publicize') <> v_public THEN
        RAISE EXCEPTION 'AGM11: epigraph_widen_act_authors: act % with target % is not a widening '
                        'act''s shape', p_act, p_to_group
            USING ERRCODE = '22023';
    END IF;
    SELECT array_agg(c.agent_id) INTO v_ids
      FROM public.epigraph_author_widening_candidates(p_claims, p_papers, p_from) c;
    IF v_ids IS NULL THEN
        RETURN;
    END IF;

    -- The ingest's locks (`IngestAuthorRepository::lock_identities_conn`), in
    -- its order; then the nodes; then everything is read again.
    FOR v_lock IN
        SELECT DISTINCT 'epigraph:ingest-author:' || v_scope || CASE
                   WHEN w.m ->> 'author_orcid' IS NOT NULL THEN ':orcid:' || (w.m ->> 'author_orcid')
                   ELSE ':name:' || (w.m ->> 'author_name') END COLLATE "C" AS k
          FROM (SELECT e.properties -> 'ingest_written' AS m FROM public.edges e
                 WHERE e.source_type = 'agent' AND e.source_id = ANY (v_ids)
                   AND e.relationship = 'authored' AND e.target_type = 'paper') w
         WHERE w.m ->> 'author_orcid' IS NOT NULL OR w.m ->> 'author_name' IS NOT NULL
         ORDER BY 1
    LOOP
        PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_lock, 0));
    END LOOP;
    PERFORM 1 FROM public.agents a WHERE a.id = ANY (v_ids) ORDER BY a.id FOR UPDATE;
    SELECT array_agg(c.agent_id ORDER BY c.affiliated, c.agent_id),
           array_agg(c.agent_id) FILTER (WHERE c.affiliated) INTO v_ids, v_affiliated
      FROM public.epigraph_author_widening_candidates(p_claims, p_papers, p_from) c
     WHERE c.agent_id = ANY (v_ids);
    IF v_ids IS NULL THEN
        RETURN;
    END IF;

    SELECT COALESCE(jsonb_agg(jsonb_build_object('orcid', h.o, 'agent_id', h.id)
                              ORDER BY h.created_at, h.id), '[]'::jsonb)
      INTO v_holders
      FROM (SELECT DISTINCT e.properties -> 'ingest_written' ->> 'author_orcid' AS o, a.id,
                   a.created_at
              FROM public.edges e JOIN public.agents a ON a.id = e.source_id
             WHERE e.source_type = 'agent' AND e.relationship = 'authored'
               AND e.target_type = 'paper'
               AND a.scope_group_id IS NOT DISTINCT FROM p_to_group
               AND NOT EXISTS (SELECT 1 FROM public.agent_merges m
                                WHERE m.merged_agent_id = a.id AND m.reverted_at IS NULL)
               AND e.properties -> 'ingest_written' ->> 'author_orcid' IN (
                    SELECT unnest(public.epigraph_author_recorded_orcids(i.id))
                      FROM unnest(v_ids) i(id))) h;
    SELECT COALESCE(jsonb_object_agg(n.agent_id::text, n.other_agent_id), '{}'::jsonb)
      INTO v_names FROM public.epigraph_author_name_matches(v_ids, p_to_group) n;

    FOREACH v_id IN ARRAY v_ids LOOP
        v_other := NULL;
        v_merge := NULL;
        SELECT a.scoped_name_key, a.display_name INTO r FROM public.agents a WHERE a.id = v_id;
        v_name := public.epigraph_author_name_key(r.display_name);
        v_orcids := public.epigraph_author_recorded_orcids(v_id);
        v_orcid := v_orcids[1];
        v_why := public.epigraph_author_hold(v_id);
        IF v_id = ANY (v_affiliated) THEN
            v_name := 'org:' || v_name;
            v_orcid := NULL;
            v_why := NULLIF(v_why, 'organisation');
        END IF;
        v_why := COALESCE(
            v_why,
            CASE WHEN public.epigraph_author_is_replaced(v_id) THEN 'author_replacement'
                 WHEN public.epigraph_author_narrower_reference(v_id, p_to_group)
                 THEN 'narrower_reference' END);

        IF v_why IS NULL AND v_orcid IS NOT NULL THEN
            SELECT (h ->> 'agent_id')::uuid INTO v_other
              FROM jsonb_array_elements(v_holders) WITH ORDINALITY x(h, n)
             WHERE h ->> 'orcid' = v_orcid
             ORDER BY public.epigraph_agents_kept_distinct(v_id, (h ->> 'agent_id')::uuid) DESC, n
             LIMIT 1;
        END IF;
        IF v_why IS NULL AND v_other IS NULL AND NOT v_public THEN
            -- The team's node with this node's key. For an ORCID that key is the
            -- ORCID's, so it is the same author, from before the marker.
            SELECT a.id INTO v_other FROM public.agents a
             WHERE a.scope_group_id = p_to_group AND a.scoped_name_key = r.scoped_name_key
               AND a.id <> v_id;
            IF v_other IS NOT NULL
               AND (v_orcid IS NULL
                    OR public.epigraph_author_recorded_orcids(v_other) <> ARRAY[]::text[]) THEN
                v_why := CASE WHEN v_orcid IS NULL THEN 'name_match' ELSE 'identity_held' END;
            END IF;
        END IF;

        IF v_why IS NULL AND v_other IS NOT NULL THEN
            PERFORM 1 FROM public.agents a WHERE a.id = v_other FOR UPDATE;
            v_why := CASE WHEN public.epigraph_agents_kept_distinct(v_id, v_other)
                          THEN 'kept_distinct' ELSE public.epigraph_author_hold(v_other) END;
            IF v_why IS NULL THEN
                BEGIN
                    v_merge := public.epigraph_merge_author_node(
                        v_id, v_other, p_act, 'orcid', v_orcid, p_to_group, p_reason);
                EXCEPTION
                    WHEN check_violation THEN
                        IF SQLERRM NOT LIKE 'TEN09%' THEN RAISE; END IF;
                        v_why := 'declared_edge';
                    WHEN unique_violation THEN
                        v_why := 'edge_conflict';
                    WHEN object_not_in_prerequisite_state THEN
                        IF SQLERRM NOT LIKE 'AGM09%' THEN RAISE; END IF;
                        v_why := 'identity_link_conflict';
                END;
            END IF;
        ELSIF v_why IS NULL THEN
            v_other := COALESCE(v_names ->> v_id::text, v_new_names ->> v_name)::uuid;
            IF v_other IS NOT NULL THEN
                v_why := 'name_match';
            ELSE
                v_meet := public.epigraph_author_edges_on_meet(v_id);
                PERFORM public.epigraph_author_set_scope(
                    v_id, p_to_group, CASE WHEN v_public THEN NULL ELSE r.scoped_name_key END);
                v_edges := v_edges + public.epigraph_author_edges_remeet(v_meet);
                v_new_names := v_new_names || jsonb_build_object(COALESCE(v_name, ''), v_id);
                IF v_orcid IS NOT NULL THEN
                    v_holders := v_holders || jsonb_build_array(
                        jsonb_build_object('orcid', v_orcid, 'agent_id', v_id));
                END IF;
            END IF;
        END IF;

        -- A node the session cannot read is not named, here or in the event.
        IF v_other IS NOT NULL AND NOT v_bypass AND NOT EXISTS (
            SELECT 1 FROM public.agents a WHERE a.id = v_other
               AND (a.scope_group_id IS NULL OR a.scope_group_id = ANY (v_groups))) THEN
            v_other := NULL;
        END IF;
        v_out := v_out || jsonb_build_array(jsonb_strip_nulls(jsonb_build_object(
            'agent_id', v_id,
            'outcome', CASE WHEN v_why IS NOT NULL THEN 'kept'
                            WHEN v_merge IS NOT NULL THEN 'merged' ELSE 'widened' END,
            'why', v_why, 'other_agent_id', v_other, 'merge_id', v_merge)));
    END LOOP;

    PERFORM pg_catalog.set_config('epigraph.author_widening_report', v_out::text, true);
    INSERT INTO public.security_events (event_type, agent_id, success, details)
    VALUES ('author.widened', v_principal, true,
            jsonb_build_object('act', p_act, 'claim_ids', to_jsonb(p_claims),
                               'from_group_ids', to_jsonb(p_from), 'to_group_id', p_to_group,
                               'reason', p_reason, 'authors', v_out, 'edges_rewritten', v_edges,
                               'migration', 476, 'session_user', session_user::text));
END $$;

-- 406's body plus its last statement.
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
    v_merged jsonb := '[]'::jsonb;
    v_tr record;
    v_moved jsonb;
    v_moved_ids uuid[];
    v_closed jsonb;
    v_copied uuid[];
    v_dis jsonb;
    v_audit uuid;
    v_merge uuid;
    v_mark jsonb;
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
        SELECT p.id, p.doi, p.owner_group_id, p.licence, p.title, p.journal,
               p.abstract_text, p.source_digest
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
        -- (b') A MERGE into the target scope's row, unless it may not run. A
        -- licensed row is never moved onto another key (255; 376's PKC06), so
        -- it is kept: an operator clears or matches the licence first.
        IF v_target IS NOT NULL AND r.licence IS NOT NULL THEN
            v_kept := v_kept || jsonb_build_array(
                jsonb_build_object('paper_id', r.id, 'why', 'licensed',
                                   'target_paper_id', v_target));
            CONTINUE;
        END IF;
        -- An edge between the two rows would become a self-edge (and its
        -- revert could not tell which end moved): kept, as merge-papers
        -- refuses it.
        IF v_target IS NOT NULL AND EXISTS (SELECT 1 FROM public.edges e
                                            WHERE (e.source_type = 'paper' AND e.source_id = r.id
                                                   AND e.target_type = 'paper'
                                                   AND e.target_id = v_target)
                                               OR (e.source_type = 'paper' AND e.source_id = v_target
                                                   AND e.target_type = 'paper'
                                                   AND e.target_id = r.id)) THEN
            v_kept := v_kept || jsonb_build_array(
                jsonb_build_object('paper_id', r.id, 'why', 'edge_to_target',
                                   'target_paper_id', v_target));
            CONTINUE;
        END IF;
        -- (c) The incident edges on their meet now, or declared (publicize's
        -- selection, over the paper's edges): re-met below once the paper,
        -- or the edges, moved.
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

        IF v_target IS NULL THEN
            -- (d) In place.
            -- The guard's per-row, per-transaction declaration (section 3).
            PERFORM pg_catalog.set_config('epigraph.paper_widening_act',
                                          pg_catalog.pg_current_xact_id()::text || ':'
                                              || r.id::text, true);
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
        ELSE
            -- (d') Merge: the moved edges first.
            SELECT x.title, x.journal, x.abstract_text, x.source_digest INTO v_tr
              FROM public.papers x WHERE x.id = v_target;
            -- Metadata disagreements are recorded on the survivor's merge
            -- record, never written onto it and never blocking.
            SELECT COALESCE(jsonb_object_agg(d.f, jsonb_build_object('survivor', d.sv,
                                                                     'merged', d.mv)),
                            '{}'::jsonb)
              INTO v_dis
              FROM (VALUES ('title', v_tr.title, r.title),
                           ('journal', v_tr.journal, r.journal),
                           ('abstract_text', v_tr.abstract_text, r.abstract_text),
                           ('source_digest', v_tr.source_digest, r.source_digest))
                   AS d(f, sv, mv)
             WHERE d.mv IS NOT NULL AND d.mv IS DISTINCT FROM d.sv;

            -- Every edge naming the merged row, as either end, any
            -- relationship, in force or retracted, is re-pointed to the
            -- survivor (the same edge row: 120/284's re-point trigger meets it
            -- with the survivor but never widens it, so (e) re-meets it),
            -- under the ingest declaration so each keeps its ingest marker:
            -- the assertion is still its principal's.
            PERFORM pg_catalog.set_config('epigraph.ingest_written_edge', 'on', true);
            WITH mv AS (
                UPDATE public.edges e
                   SET source_id = CASE WHEN e.source_type = 'paper' AND e.source_id = r.id
                                        THEN v_target ELSE e.source_id END,
                       target_id = CASE WHEN e.target_type = 'paper' AND e.target_id = r.id
                                        THEN v_target ELSE e.target_id END
                 WHERE (e.source_type = 'paper' AND e.source_id = r.id)
                    OR (e.target_type = 'paper' AND e.target_id = r.id)
                RETURNING e.id, e.relationship::text AS rel,
                          CASE WHEN e.source_type = 'paper' AND e.source_id = v_target
                                    AND e.target_type = 'paper' AND e.target_id = v_target
                               THEN 'both'
                               WHEN e.source_type = 'paper' AND e.source_id = v_target
                               THEN 'source' ELSE 'target' END AS end_
            )
            SELECT COALESCE(jsonb_agg(jsonb_build_object('edge_id', mv.id, 'end', mv.end_,
                                                         'relationship', mv.rel)
                                      ORDER BY mv.id), '[]'::jsonb),
                   COALESCE(array_agg(mv.id ORDER BY mv.id), ARRAY[]::uuid[])
              INTO v_moved, v_moved_ids
              FROM mv;
            PERFORM pg_catalog.set_config('epigraph.ingest_written_edge', '', true);
        END IF;

        -- (e) Re-meet (publicize's rule; a re-pointed edge's trigger never
        -- widens it, so the merge needs this too).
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
        IF v_target IS NOT NULL THEN
            -- A moved edge that now states, in force, a fact the survivor
            -- already held in force (same ends, relationship, ingest
            -- principal and tenancy: merge-papers' parallel rule) is closed,
            -- so no fact is held twice; its window is recorded for the
            -- revert. Two principals' rows of one fact are not parallel: the
            -- document is still counted once (one paper).
            WITH par AS (
                SELECT m.id, m.valid_to AS prior
                  FROM public.edges m
                 WHERE m.id = ANY (v_moved_ids)
                   AND (m.valid_to IS NULL OR m.valid_to > now())
                   AND EXISTS (
                       SELECT 1 FROM public.edges c
                        WHERE NOT (c.id = ANY (v_moved_ids))
                          AND c.relationship = m.relationship
                          AND (c.valid_to IS NULL OR c.valid_to > now())
                          AND c.source_id = m.source_id AND c.source_type = m.source_type
                          AND c.target_id = m.target_id AND c.target_type = m.target_type
                          AND COALESCE(c.properties -> 'ingest_written' ->> 'by',
                                       (SELECT min(substr(l, 28)) FROM unnest(c.labels) l
                                         WHERE l LIKE 'epigraph:ingest_written_by:%'))
                              IS NOT DISTINCT FROM
                              COALESCE(m.properties -> 'ingest_written' ->> 'by',
                                       (SELECT min(substr(l, 28)) FROM unnest(m.labels) l
                                         WHERE l LIKE 'epigraph:ingest_written_by:%'))
                          AND (c.properties ->> 'ingested_by')
                              IS NOT DISTINCT FROM (m.properties ->> 'ingested_by')
                          AND c.visibility = m.visibility
                          AND c.owner_group_id IS NOT DISTINCT FROM m.owner_group_id
                          AND c.co_owner_group_id IS NOT DISTINCT FROM m.co_owner_group_id)
                 ORDER BY m.id
                   FOR UPDATE
            ), cl AS (
                UPDATE public.edges e SET valid_to = now()
                  FROM par WHERE e.id = par.id
                RETURNING e.id, par.prior, e.valid_to
            )
            SELECT COALESCE(jsonb_object_agg(cl.id::text,
                                             jsonb_build_object('prior_valid_to', cl.prior,
                                                                'valid_to', cl.valid_to)),
                            '{}'::jsonb)
              INTO v_closed
              FROM cl;

            -- Every ingest's provenance: each principal's ingest record is
            -- copied onto the survivor unless the survivor has one of that
            -- principal (its own wins), as merge-papers does.
            WITH ins AS (
                INSERT INTO public.paper_ingest_records
                    (paper_id, ingested_by, human_id, prompt_snapshot_id, snapshot_started_at,
                     workflow_id, tool, ingested_at)
                SELECT v_target, d.ingested_by, d.human_id, d.prompt_snapshot_id,
                       d.snapshot_started_at, d.workflow_id, d.tool, d.ingested_at
                  FROM public.paper_ingest_records d WHERE d.paper_id = r.id
                ON CONFLICT DO NOTHING
                RETURNING ingested_by
            )
            SELECT COALESCE(array_agg(ins.ingested_by ORDER BY ins.ingested_by),
                            ARRAY[]::uuid[])
              INTO v_copied FROM ins;

            -- The merged row is RETIRED, not deleted: re-keyed through 376's
            -- audited definer, so no lookup of the document's key reaches it
            -- and a later private ingest of the document by its group gets a
            -- row of its own. Its merge record is the redirect (section 6).
            -- 376's definer clears the row's unresolved-key mark with the
            -- re-key; the record keeps it for the revert.
            v_mark := NULL;
            SELECT jsonb_build_object('marked_at', u.marked_at, 'audit_id', u.audit_id)
              INTO v_mark
              FROM public.paper_key_unresolved u WHERE u.paper_id = r.id;
            v_audit := public.epigraph_correct_paper_doi(
                r.id, 'urn:epigraph:merged:' || r.id::text,
                'paper widening (' || p_act || '): merged into paper ' || v_target::text
                || ': ' || p_reason);

            INSERT INTO public.paper_merges
                (act, merged_paper_id, merged_into, old_doi, retired_doi, from_group_id,
                 to_group_id, principal_id, reason, moved_edges, closed_edges,
                 records_copied, disagreements, correction_audit_id, unresolved_mark)
            VALUES (p_act, r.id, v_target, r.doi, 'urn:epigraph:merged:' || r.id::text,
                    r.owner_group_id, p_to_group, v_principal, p_reason, v_moved, v_closed,
                    v_copied, v_dis, v_audit, v_mark)
            RETURNING id INTO v_merge;

            v_edges := v_edges + cardinality(v_moved_ids);
            v_merged := v_merged || jsonb_build_array(
                jsonb_build_object('paper_id', r.id, 'merged_into', v_target,
                                   'merge_id', v_merge, 'edges_moved', cardinality(v_moved_ids),
                                   'edges_closed', (SELECT count(*) FROM jsonb_object_keys(v_closed)),
                                   'records_copied', cardinality(v_copied),
                                   'disagreements', (SELECT COALESCE(jsonb_agg(k ORDER BY k), '[]'::jsonb)
                                                       FROM jsonb_object_keys(v_dis) k)));
        ELSE
            v_widened := v_widened || r.id;
        END IF;
    END LOOP;

    IF cardinality(v_widened) > 0 OR jsonb_array_length(v_kept) > 0
       OR jsonb_array_length(v_merged) > 0 THEN
        INSERT INTO public.security_events (event_type, agent_id, success, details)
        VALUES ('paper.widened', v_principal, true,
                jsonb_build_object('act', p_act,
                                   'claim_ids', to_jsonb(p_claims),
                                   'from_group_ids', to_jsonb(p_from),
                                   'to_group_id', p_to_group,
                                   'reason', p_reason,
                                   'papers_widened', to_jsonb(v_widened),
                                   'papers_merged', v_merged,
                                   'papers_kept', v_kept,
                                   'edges_rewritten', v_edges,
                                   'migration', 406,
                                   'session_user', session_user::text));
    END IF;
    -- 476: the author nodes of the act's claims and papers follow them.
    PERFORM public.epigraph_widen_act_authors(
        p_claims,
        v_widened || ARRAY(SELECT (x ->> 'merged_into')::uuid FROM jsonb_array_elements(v_merged) x),
        p_from, p_to_group, p_act, p_reason);
END $$;

-- ===================================================================
-- E. A PERSON'S MERGE, THE REDIRECT AND THE REVERT
-- ===================================================================
-- The node a merged one resolves to, at the end of its chain of live merges,
-- or NULL. Answered only to a session that may read BOTH (405's
-- `agents_identity` arms, as 406's `epigraph_paper_merged_into`).
CREATE FUNCTION public.epigraph_agent_merged_into(p_agent uuid)
RETURNS uuid
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_groups uuid[] := COALESCE(public.epigraph_session_groups(), ARRAY[]::uuid[]);
    v_cur uuid := p_agent;
    v_next uuid;
    v_hops integer := 0;
BEGIN
    IF p_agent IS NULL THEN
        RETURN NULL;
    END IF;
    LOOP
        SELECT m.merged_into INTO v_next FROM public.agent_merges m
         WHERE m.merged_agent_id = v_cur AND m.reverted_at IS NULL;
        EXIT WHEN v_next IS NULL OR v_hops >= 16;
        v_cur := v_next;
        v_hops := v_hops + 1;
    END LOOP;
    IF v_cur = p_agent THEN
        RETURN NULL;
    END IF;
    IF public.epigraph_bypass()
       OR (SELECT count(*) FROM public.agents a
            WHERE a.id IN (p_agent, v_cur)
              AND (a.scope_group_id IS NULL OR a.scope_group_id = ANY (v_groups))) = 2 THEN
        RETURN v_cur;
    END IF;
    RETURN NULL;
END $$;

-- Merge `p_duplicate`, a group's author node, into `p_canonical` because a
-- person says they are one author. It ends the marks that kept the two apart,
-- and widens nothing. Refuses, changing nothing: AGM02 a blank reason; AGM06 a
-- node that is absent, already merged, or the same twice; AGM07 a duplicate
-- that is not a group's node; AGM08 a node that is no author record, or two
-- ORCIDs; AGM09 links to two people; AGM10 an edge somebody new could read.
CREATE FUNCTION public.epigraph_merge_authors(
    p_canonical uuid, p_duplicate uuid, p_reason text)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_scope uuid;
    v_why text;
    v_orcids text[];
    v_c uuid[];
    v_d uuid[];
    v_merge uuid;
    v_ended uuid[];
BEGIN
    IF p_reason IS NULL OR btrim(p_reason) = '' THEN
        RAISE EXCEPTION 'AGM02: a reason is needed; nothing was changed' USING ERRCODE = '22023';
    END IF;
    PERFORM 1 FROM public.agents a
      WHERE a.id IN (p_canonical, p_duplicate) ORDER BY a.id FOR UPDATE;
    IF p_canonical IS NOT DISTINCT FROM p_duplicate
       OR (SELECT count(*) FROM public.agents a WHERE a.id IN (p_canonical, p_duplicate)) <> 2
       OR EXISTS (SELECT 1 FROM public.agent_merges m WHERE m.reverted_at IS NULL
                     AND m.merged_agent_id IN (p_canonical, p_duplicate)) THEN
        RAISE EXCEPTION 'AGM06: name two different author nodes, neither of them merged already; '
                        'nothing was changed'
            USING ERRCODE = '22023';
    END IF;
    SELECT a.scope_group_id INTO v_scope FROM public.agents a WHERE a.id = p_duplicate;
    IF v_scope IS NULL THEN
        RAISE EXCEPTION 'AGM07: % is a public node, and only a group''s node can be merged away; '
                        'nothing was changed', p_duplicate
            USING ERRCODE = '22023';
    END IF;
    SELECT array_agg(DISTINCT o) INTO v_orcids
      FROM (SELECT unnest(public.epigraph_author_recorded_orcids(p_canonical)) AS o
            UNION SELECT unnest(public.epigraph_author_recorded_orcids(p_duplicate))) x;
    v_why := COALESCE(public.epigraph_author_hold(p_canonical),
                      public.epigraph_author_hold(p_duplicate),
                      CASE WHEN public.epigraph_author_is_replaced(p_duplicate)
                           THEN 'author_replacement'
                           WHEN cardinality(v_orcids) > 1 THEN 'conflicting_orcid' END);
    IF v_why IS NOT NULL THEN
        RAISE EXCEPTION 'AGM08: author nodes % and % cannot be merged (%); nothing was changed',
                        p_canonical, p_duplicate, v_why
            USING ERRCODE = '22023';
    END IF;
    v_c := ARRAY(SELECT x.agent_id FROM public.epigraph_agent_absorbed(p_canonical) x);
    v_d := ARRAY(SELECT x.agent_id FROM public.epigraph_agent_absorbed(p_duplicate) x);

    v_merge := public.epigraph_merge_author_node(
        p_duplicate, p_canonical, 'named', 'named', v_orcids[1],
        (SELECT a.scope_group_id FROM public.agents a WHERE a.id = p_canonical), p_reason);

    WITH u AS (
        UPDATE public.agent_kept_distinct k SET ended_at = now(), ended_by_merge = v_merge
         WHERE k.ended_at IS NULL
           AND ((k.agent_low = ANY (v_c) AND k.agent_high = ANY (v_d))
             OR (k.agent_low = ANY (v_d) AND k.agent_high = ANY (v_c)))
        RETURNING k.id)
    SELECT COALESCE(array_agg(u.id), ARRAY[]::uuid[]) INTO v_ended FROM u;
    INSERT INTO public.security_events (event_type, agent_id, success, details)
    VALUES ('author.merged', public.epigraph_principal_id(), true,
            jsonb_build_object('merge_id', v_merge, 'agent_id', p_duplicate,
                               'merged_into', p_canonical, 'marks_ended', to_jsonb(v_ended),
                               'reason', p_reason, 'migration', 476,
                               'session_user', session_user::text));
    RETURN v_merge;
END $$;

-- Revert one merge. In one transaction: the row gets its key back; every edge
-- the merge moved that still runs at the survivor goes back, with the tenancy
-- it had if nothing changed it since and else its endpoints'; what the merge
-- closed, retired or rewrote is undone where it still stands as the merge left
-- it; the link to a person goes back; and the pair is marked, with any mark the
-- merge had ended. If the group has ingested the author again, that newer node
-- keeps the key, this one gets a fresh one, and the report says so. An edge
-- written since at the survivor stays there. Refuses, changing nothing: AGM01
-- no such merge; AGM02 a blank reason; AGM03 reverted already; AGM04 the
-- survivor was merged on (revert that merge first); AGM05 the row no longer has
-- its retired key.
CREATE FUNCTION public.epigraph_revert_agent_merge(p_merge uuid, p_reason text)
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    m record;
    x record;
    v_principal uuid := public.epigraph_principal_id();
    v_key bytea;
    v_holder uuid;
    v_same boolean;
    v_rows bigint;
    v_back bigint := 0;
    v_left jsonb := '[]'::jsonb;
    v_reopened bigint := 0;
    v_records bigint := 0;
    v_links bigint := 0;
    v_marks uuid[];
    v_report jsonb;
BEGIN
    IF p_reason IS NULL OR btrim(p_reason) = '' THEN
        RAISE EXCEPTION 'AGM02: a reason is needed; nothing was changed' USING ERRCODE = '22023';
    END IF;
    SELECT * INTO m FROM public.agent_merges am WHERE am.id = p_merge;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'AGM01: no author merge %; nothing was changed', p_merge
            USING ERRCODE = '22023';
    END IF;
    -- As the acts: the ingest's lock, the nodes, then the record.
    IF m.orcid IS NOT NULL THEN
        PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
            'epigraph:ingest-author:' || m.from_group_id::text || ':orcid:' || m.orcid, 0));
    END IF;
    PERFORM 1 FROM public.agents a
      WHERE a.id IN (m.merged_agent_id, m.merged_into) ORDER BY a.id FOR UPDATE;
    SELECT * INTO m FROM public.agent_merges am WHERE am.id = p_merge FOR UPDATE;
    IF m.reverted_at IS NOT NULL THEN
        RAISE EXCEPTION 'AGM03: author merge % was reverted at %; nothing was changed',
                        p_merge, m.reverted_at
            USING ERRCODE = '55000';
    END IF;
    IF EXISTS (SELECT 1 FROM public.agent_merges n
                WHERE n.merged_agent_id = m.merged_into AND n.reverted_at IS NULL) THEN
        RAISE EXCEPTION 'AGM04: % was itself merged into another node since; revert that merge '
                        'first; nothing was changed', m.merged_into
            USING ERRCODE = '55000';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM public.agents a
                    WHERE a.id = m.merged_agent_id AND a.scope_group_id = m.from_group_id
                      AND a.scoped_name_key = m.retired_scoped_name_key) THEN
        RAISE EXCEPTION 'AGM05: author node % no longer has its retired key; nothing was changed',
                        m.merged_agent_id
            USING ERRCODE = '55000';
    END IF;

    SELECT a.id INTO v_holder FROM public.agents a
     WHERE a.scope_group_id = m.from_group_id AND a.scoped_name_key = m.old_scoped_name_key;
    v_key := CASE WHEN v_holder IS NULL THEN m.old_scoped_name_key
                  ELSE sha256(convert_to('epigraph:reverted-author:' || p_merge::text, 'UTF8')) END;
    PERFORM public.epigraph_author_set_scope(m.merged_agent_id, m.from_group_id, v_key);

    FOR x IN SELECT j.k::uuid AS id, j.v AS was FROM jsonb_each(m.moved_edges) j(k, v) ORDER BY 1
    LOOP
        SELECT (e.visibility::text, e.owner_group_id::text, e.co_owner_group_id::text)
               IS NOT DISTINCT FROM (x.was #>> '{now,visibility}', x.was #>> '{now,owner}',
                                     x.was #>> '{now,co_owner}')
          INTO v_same FROM public.edges e WHERE e.id = x.id FOR UPDATE;
        v_rows := 0;
        PERFORM pg_catalog.set_config('epigraph.ingest_written_edge', 'on', true);
        BEGIN
            IF x.was ->> 'end' = 'source' THEN
                UPDATE public.edges e SET source_id = m.merged_agent_id
                 WHERE e.id = x.id AND e.relationship = x.was ->> 'relationship'
                   AND e.source_type = 'agent' AND e.source_id = m.merged_into;
            ELSE
                UPDATE public.edges e SET target_id = m.merged_agent_id
                 WHERE e.id = x.id AND e.relationship = x.was ->> 'relationship'
                   AND e.target_type = 'agent' AND e.target_id = m.merged_into;
            END IF;
            GET DIAGNOSTICS v_rows = ROW_COUNT;
        EXCEPTION
            WHEN check_violation THEN
                -- 470: the edge's declaration leaves no room for its old end now.
                IF SQLERRM NOT LIKE 'TEN09%' THEN RAISE; END IF;
            WHEN foreign_key_violation THEN
                NULL;  -- its other end is gone since
        END;
        PERFORM pg_catalog.set_config('epigraph.ingest_written_edge', '', true);
        IF v_rows = 0 THEN
            v_left := v_left || to_jsonb(x.id);
            CONTINUE;
        END IF;
        v_back := v_back + 1;
        IF v_same THEN
            UPDATE public.edges e
               SET visibility = x.was ->> 'visibility', owner_group_id = (x.was ->> 'owner')::uuid,
                   co_owner_group_id = (x.was ->> 'co_owner')::uuid
             WHERE e.id = x.id
               AND (e.visibility::text, e.owner_group_id, e.co_owner_group_id)
                   IS DISTINCT FROM (x.was ->> 'visibility', (x.was ->> 'owner')::uuid,
                                     (x.was ->> 'co_owner')::uuid);
        END IF;
    END LOOP;

    FOR x IN SELECT j.k::uuid AS id, (j.v ->> 'prior_valid_to')::timestamptz AS prior,
                    (j.v ->> 'valid_to')::timestamptz AS set_to
               FROM jsonb_each(m.closed_edges || m.retired_edges) j(k, v) ORDER BY 1
    LOOP
        UPDATE public.edges e SET valid_to = x.prior WHERE e.id = x.id AND e.valid_to = x.set_to
           AND public.epigraph_author_edge_ends_exist(e.id);
        GET DIAGNOSTICS v_rows = ROW_COUNT;
        v_reopened := v_reopened + v_rows;
    END LOOP;

    PERFORM pg_catalog.set_config('epigraph.ingest_record_edge', 'on', true);
    FOR x IN SELECT j.k::uuid AS id, j.v AS was FROM jsonb_each(m.rewritten_records) j(k, v)
              ORDER BY 1
    LOOP
        UPDATE public.edges r
           SET properties = jsonb_set(r.properties, '{ingest_authors}', x.was -> 'was'),
               signature = decode(x.was ->> 'signature', 'hex'),
               signer_id = (x.was ->> 'signer')::uuid,
               content_hash = decode(x.was ->> 'content_hash', 'hex')
         WHERE r.id = x.id AND r.properties -> 'ingest_authors' = x.was -> 'now'
           AND public.epigraph_author_edge_ends_exist(r.id);
        GET DIAGNOSTICS v_rows = ROW_COUNT;
        v_records := v_records + v_rows;
    END LOOP;
    PERFORM pg_catalog.set_config('epigraph.ingest_record_edge', '', true);

    FOR x IN SELECT l.id, l.human_agent_id, l.approved_by, l.reason
               FROM jsonb_array_elements(m.moved_identity_links) j(v)
               JOIN public.agent_identity_links l ON l.id = (j.v ->> 'new')::uuid
              WHERE l.revoked_at IS NULL
    LOOP
        UPDATE public.agent_identity_links l
           SET revoked_at = now(), revoked_by = COALESCE(v_principal, x.approved_by),
               revoke_reason = 'author merge ' || p_merge::text || ' reverted'
         WHERE l.id = x.id;
        INSERT INTO public.agent_identity_links (ingest_agent_id, human_agent_id, approved_by, reason)
        VALUES (m.merged_agent_id, x.human_agent_id, x.approved_by, x.reason);
        v_links := v_links + 1;
    END LOOP;

    WITH pairs AS (
        SELECT LEAST(m.merged_agent_id, m.merged_into) AS lo,
               GREATEST(m.merged_agent_id, m.merged_into) AS hi
        UNION
        SELECT k.agent_low, k.agent_high FROM public.agent_kept_distinct k
         WHERE k.ended_by_merge = p_merge
    ), ins AS (
        INSERT INTO public.agent_kept_distinct (agent_low, agent_high, from_merge, reason)
        SELECT pairs.lo, pairs.hi, p_merge, p_reason FROM pairs
        ON CONFLICT (agent_low, agent_high) WHERE ended_at IS NULL DO NOTHING
        RETURNING id)
    SELECT COALESCE(array_agg(ins.id), ARRAY[]::uuid[]) INTO v_marks FROM ins;

    v_report := jsonb_build_object(
        'merge_id', p_merge, 'agent_id', m.merged_agent_id, 'merged_into', m.merged_into,
        'edges_moved_back', v_back, 'edges_left', v_left, 'edges_reopened', v_reopened,
        'records_restored', v_records, 'links_restored', v_links,
        'kept_distinct', to_jsonb(v_marks))
        || CASE WHEN v_holder IS NULL THEN '{}'::jsonb
                ELSE jsonb_build_object('identity_not_restored', v_holder) END;
    UPDATE public.agent_merges am
       SET reverted_at = now(), reverted_by = session_user::text, revert_reason = p_reason,
           revert_report = v_report
     WHERE am.id = p_merge;
    INSERT INTO public.security_events (event_type, agent_id, success, details)
    VALUES ('author.merge_reverted', v_principal, true,
            v_report || jsonb_build_object('reason', p_reason, 'migration', 476,
                                           'session_user', session_user::text));
    RETURN v_report;
END $$;

-- ===================================================================
-- F. OWNERSHIP AND GRANTS
-- ===================================================================
DO $$
DECLARE
    f text;
    v_maint boolean := EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                                WHERE rolname = 'epigraph_maintenance');
    v_app boolean := EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app');
BEGIN
    FOREACH f IN ARRAY ARRAY[
        'epigraph_author_widening_candidates(uuid[], uuid[], uuid[])',
        'epigraph_author_narrower_reference(uuid, uuid)',
        'epigraph_author_name_key(text)',
        'epigraph_author_name_matches(uuid[], uuid)',
        'epigraph_author_recorded_orcids(uuid)',
        'epigraph_author_hold(uuid)',
        'epigraph_author_is_replaced(uuid)',
        'epigraph_agent_absorbed(uuid)',
        'epigraph_agents_kept_distinct(uuid, uuid)',
        'epigraph_author_edges_on_meet(uuid)',
        'epigraph_author_edges_remeet(uuid[])',
        'epigraph_author_edge_ends_exist(uuid)',
        'epigraph_author_set_scope(uuid, uuid, bytea)',
        'epigraph_merge_author_node(uuid, uuid, text, text, text, uuid, text)',
        'epigraph_widen_act_authors(uuid[], uuid[], uuid[], uuid, text, text)',
        'epigraph_agent_merged_into(uuid)',
        'epigraph_merge_authors(uuid, uuid, text)',
        'epigraph_revert_agent_merge(uuid, text)'] LOOP
        EXECUTE 'REVOKE EXECUTE ON FUNCTION public.' || f || ' FROM PUBLIC';
        IF v_app THEN
            EXECUTE 'REVOKE EXECUTE ON FUNCTION public.' || f || ' FROM epigraph_app';
        END IF;
        IF v_maint THEN
            EXECUTE 'ALTER FUNCTION public.' || f || ' OWNER TO epigraph_maintenance';
        END IF;
    END LOOP;
    IF v_app THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_agent_merged_into(uuid) TO epigraph_app';
    END IF;
    IF NOT v_maint THEN
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 476 functions stay '
                     'owned by the migration runner.';
    END IF;
END $$;
