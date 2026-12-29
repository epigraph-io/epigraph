-- 568_publicize_workflow_rows.sql
-- A person who publicizes a workflow's claims may ask, in the same act, for
-- the workflow itself to become public. It never follows from the claims
-- alone (spec `docs/tenancy/share-with-team.md` section 3.2).
--
-- WHY
-- `epigraph_publicize_claims` (206, last re-stated by 482) makes claims public.
-- The `workflows` row that lists them, its `executes` edges and its records
-- stayed the group's, and only a maintenance session could change that (183).
-- So a team could publish every step of a plan and nobody could find the plan.
--
-- WHAT (one new function and one policy; no existing body is re-stated)
--   1. `epigraph_publicize_workflow_rows(uuid[], text)`: makes the rows of
--      whole lineages (every generation the caller reads) public. The gate is
--      the one for claims: a registered person, a live admin of the group that
--      owns the row, an agent within its declared scope, nothing sealed. On top
--      of it, every plan claim the caller reads must be public already
--      (operation atoms aside, as in 524). A lineage goes whole or stays whole;
--      one that stays is an OUTCOME with its reason. A generation or a plan
--      claim the caller cannot read stays; the answer says whether there was
--      one (`parts_unread`), not how many nor which. The owner group is
--      unchanged, as for a claim.
--   2. The audit event is the definer's to write, as 396 and 524 did.
--
-- WHAT FOLLOWS THE ROW: its execution records (240) and outcome reports (363),
-- by triggers that already exist, whoever filed them, except the ones their
-- reporter owns. Its edges: 368's trigger never makes an edge public, so this
-- function does, by the rule `epigraph_publicize_claims` has for claims: an
-- edge whose tuple was its endpoint meet, which is not declared, and whose two
-- ends are public now. It is owned by the workflow's group (413).
--
-- LOCKS: rows in id order, then edges in id order, both SKIP LOCKED with a
-- count: one that another transaction holds answers VIS04 (retry). The engine
-- takes the rows before the claims, as every plan edit does. The edges are
-- locked BEFORE their ends are read for the last time: a take-back that hides
-- a claim meanwhile has either written the edge already (VIS04), or waits for
-- this transaction and then narrows the edge it left.
--
-- NOT CHANGED: publicizing claims without naming the workflow leaves its row
-- where it is. Nothing here makes a public row private again.
--
-- UNDO: `docs/runbooks/568-undo.sql`, before `524-undo.sql` (which drops the
-- plan function this one reads), `363-undo.sql` and `240-undo.sql`. It
-- re-states no object of another migration.
--
-- DEPLOY: before the binaries that call it. They call it only when a workflow
-- is named.

SET LOCAL lock_timeout = '3s';

-- PL/pgSQL looks up what a body names when it runs, so a function or column
-- that is missing here would show as a failed act, not as a failed migration.
DO $$
DECLARE
    v_missing text;
BEGIN
    SELECT string_agg(x.what, ', ' ORDER BY x.what) INTO v_missing FROM (
        SELECT f.sig AS what
          FROM unnest(ARRAY[
                'epigraph_bypass()', 'epigraph_definer_bypass()',
                'epigraph_principal_id()', 'epigraph_session_groups()',
                'epigraph_is_human_operator(uuid)', 'epigraph_live_memberships(uuid)',
                'epigraph_require_agent_scope(uuid, uuid, text)',
                'epigraph_workflow_plan_claims(uuid[])',
                'epigraph_node_tenancy(uuid, text)',
                'epigraph_edge_source_owned(text, text)',
                'epigraph_edge_writer_scope(text, text)']) AS f(sig)
         WHERE to_regprocedure('public.' || f.sig) IS NULL
        UNION ALL
        SELECT t.tab || '.' || c.col
          FROM (VALUES
                ('workflows', ARRAY['id', 'canonical_name', 'generation', 'visibility',
                                    'owner_group_id']),
                ('claims', ARRAY['id', 'visibility', 'owner_group_id']),
                ('edges', ARRAY['id', 'source_id', 'source_type', 'target_id', 'target_type',
                                'visibility', 'owner_group_id', 'co_owner_group_id',
                                'declared_owner_group_id', 'writer_group_id']),
                ('edge_encryption', ARRAY['edge_id']),
                ('groups', ARRAY['id']),
                ('security_events', ARRAY['event_type', 'agent_id', 'success', 'created_at',
                                          'details']),
                ('behavioral_executions', ARRAY['id', 'workflow_id', 'reporter_owned']),
                ('workflow_outcome_reports', ARRAY['id', 'workflow_id', 'reporter_owned'])
               ) AS t(tab, cols), unnest(t.cols) AS c(col)
         WHERE NOT EXISTS (
                SELECT 1 FROM pg_catalog.pg_attribute a
                 WHERE a.attrelid = to_regclass('public.' || t.tab)
                   AND a.attname = c.col AND a.attnum > 0 AND NOT a.attisdropped)) x;
    IF v_missing IS NOT NULL THEN
        RAISE EXCEPTION '568: this database lacks what the workflow publish function uses: %. '
                        'Nothing was changed', v_missing
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===================================================================
-- 1. THE ROWS BECOME PUBLIC
-- ===================================================================

CREATE FUNCTION public.epigraph_publicize_workflow_rows(p_workflow_ids uuid[], p_reason text)
RETURNS TABLE (workflow_id uuid, canonical_name text, generation integer, outcome text,
               claims_behind uuid[], records_moved bigint, parts_unread boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE
    v_principal uuid := public.epigraph_principal_id();
    v_readable uuid[] := COALESCE(public.epigraph_session_groups(), ARRAY[]::uuid[]);
    v_person boolean;
    v_ids uuid[];
    v_rows uuid[];
    v_mine uuid[];
    v_all bigint;
    v_got bigint;
    v_out_ids uuid[];
    v_out text[];
    v_go uuid[];
    v_owners uuid[];
    v_edges uuid[] := ARRAY[]::uuid[];
    v_edges_public bigint := 0;
    v_runs uuid[] := ARRAY[]::uuid[];
    v_reports uuid[] := ARRAY[]::uuid[];
    v_unread boolean := false;
BEGIN
    IF v_principal IS NULL THEN
        RAISE EXCEPTION 'VIS01: publicizing a workflow needs an authenticated principal; '
                        'nothing was changed' USING ERRCODE = '42501';
    END IF;
    SELECT array_agg(DISTINCT x) INTO v_ids FROM unnest(p_workflow_ids) x WHERE x IS NOT NULL;
    IF v_ids IS NULL OR cardinality(v_ids) > 500
       OR p_reason IS NULL OR length(btrim(p_reason)) = 0 THEN
        RAISE EXCEPTION 'VIS03: publicizing a workflow needs 1 to 500 workflow ids and a '
                        'non-empty reason; nothing was changed' USING ERRCODE = '22023';
    END IF;
    v_person := public.epigraph_is_human_operator(v_principal);

    -- Whole lineages: every generation the caller reads.
    SELECT array_agg(w.id ORDER BY w.id) INTO v_rows
      FROM public.workflows w
     WHERE (w.visibility::text = 'public' OR w.owner_group_id = ANY(v_readable))
       AND w.canonical_name IN (
             SELECT n.canonical_name FROM public.workflows n
              WHERE n.id = ANY(v_ids)
                AND (n.visibility::text = 'public' OR n.owner_group_id = ANY(v_readable)));
    v_rows := COALESCE(v_rows, ARRAY[]::uuid[]);

    SELECT count(*) INTO v_all FROM public.workflows w
     WHERE w.id = ANY(v_rows) AND w.visibility::text = 'group';
    SELECT array_agg(l.id ORDER BY l.id) INTO v_mine FROM (
        SELECT w.id FROM public.workflows w
         WHERE w.id = ANY(v_rows) AND w.visibility::text = 'group'
           AND w.owner_group_id = ANY(v_readable)
         ORDER BY w.id FOR UPDATE SKIP LOCKED) l;
    v_mine := COALESCE(v_mine, ARRAY[]::uuid[]);
    IF v_all <> cardinality(v_mine) THEN
        RAISE EXCEPTION 'VIS04: a workflow changed while it was being publicized; nothing was '
                        'changed, retry' USING ERRCODE = '40001';
    END IF;

    WITH behind AS MATERIALIZED (
        SELECT DISTINCT p.workflow_id AS wid
          FROM public.epigraph_workflow_plan_claims(v_mine) p
          JOIN public.claims c ON c.id = p.claim_id
         WHERE NOT p.is_operation AND c.visibility::text = 'group'
           AND c.owner_group_id = ANY(v_readable)
    ), judged AS (
        SELECT w.id, w.canonical_name AS cn,
               CASE
                 WHEN w.visibility::text = 'public' THEN 'already_there'
                 WHEN NOT v_person THEN 'refused_not_human'
                 WHEN NOT EXISTS (SELECT 1 FROM public.epigraph_live_memberships(v_principal) m
                                   WHERE m.group_id = w.owner_group_id AND m.role = 'admin')
                   THEN 'refused_row_not_admin'
                 WHEN EXISTS (SELECT 1 FROM public.edge_encryption x
                                JOIN public.edges e ON e.id = x.edge_id
                               WHERE (e.source_type = 'workflow' AND e.source_id = w.id)
                                  OR (e.target_type = 'workflow' AND e.target_id = w.id))
                   THEN 'refused_sealed_edge'
                 WHEN EXISTS (SELECT 1 FROM behind b WHERE b.wid = w.id)
                   THEN 'refused_plan_private'
                 ELSE 'publicize'
               END AS o
          FROM public.workflows w WHERE w.id = ANY(v_rows)
    ), whole AS (
        -- A lineage becomes public whole or not at all.
        SELECT j.id,
               CASE WHEN j.o = 'publicize'
                         AND EXISTS (SELECT 1 FROM judged k
                                      WHERE k.cn = j.cn
                                        AND k.o NOT IN ('publicize', 'already_there'))
                    THEN 'refused_generation_behind' ELSE j.o END AS o
          FROM judged j
    )
    SELECT array_agg(h.id ORDER BY h.id), array_agg(h.o ORDER BY h.id),
           COALESCE(array_agg(h.id ORDER BY h.id) FILTER (WHERE h.o = 'publicize'),
                    ARRAY[]::uuid[])
      INTO v_out_ids, v_out, v_go
      FROM whole h;

    IF cardinality(v_go) > 0 THEN
        SELECT array_agg(DISTINCT w.owner_group_id) INTO v_owners
          FROM public.workflows w WHERE w.id = ANY(v_go);
        PERFORM public.epigraph_require_agent_scope(v_principal, o.g, 'share_publicize')
           FROM unnest(v_owners) AS o(g) ORDER BY o.g;

        -- The rows' group edges, held from here on (header, LOCKS), and of
        -- them the undeclared ones whose tuple is their endpoint meet now.
        SELECT count(*) INTO v_all FROM public.edges e
         WHERE e.visibility::text = 'group'
           AND ((e.source_type = 'workflow' AND e.source_id = ANY(v_go))
                OR (e.target_type = 'workflow' AND e.target_id = ANY(v_go)));
        SELECT array_agg(l.id ORDER BY l.id) INTO v_edges FROM (
            SELECT e.id FROM public.edges e
             WHERE e.visibility::text = 'group'
               AND ((e.source_type = 'workflow' AND e.source_id = ANY(v_go))
                    OR (e.target_type = 'workflow' AND e.target_id = ANY(v_go)))
             ORDER BY e.id FOR UPDATE SKIP LOCKED) l;
        v_edges := COALESCE(v_edges, ARRAY[]::uuid[]);
        IF v_all <> cardinality(v_edges) THEN
            RAISE EXCEPTION 'VIS04: a link of the workflow changed while it was being '
                            'publicized; nothing was changed, retry' USING ERRCODE = '40001';
        END IF;
        SELECT COALESCE(array_agg(m.id ORDER BY m.id), ARRAY[]::uuid[]) INTO v_edges FROM (
            SELECT e.id, e.owner_group_id, e.co_owner_group_id,
                   s.v::text AS sv, s.g AS sg, t.v::text AS tv, t.g AS tg
              FROM public.edges e
              CROSS JOIN LATERAL public.epigraph_node_tenancy(e.source_id, e.source_type) s
              CROSS JOIN LATERAL public.epigraph_node_tenancy(e.target_id, e.target_type) t
             WHERE e.id = ANY(v_edges) AND e.declared_owner_group_id IS NULL) m
         WHERE (m.owner_group_id, m.co_owner_group_id) IS NOT DISTINCT FROM (
                 CASE WHEN m.sv = 'group' THEN m.sg ELSE m.tg END,
                 CASE WHEN m.sv = 'group' AND m.tv = 'group' AND m.sg <> m.tg THEN m.tg END);

        PERFORM pg_catalog.set_config('search_path', 'public, pg_temp', true);  -- see 206's header
        UPDATE public.workflows w SET visibility = 'public'
         WHERE w.id = ANY(v_go) AND w.visibility::text = 'group';
        GET DIAGNOSTICS v_got = ROW_COUNT;
        IF v_got <> cardinality(v_go) THEN
            RAISE EXCEPTION 'VIS04: a workflow changed while it was being publicized; nothing '
                            'was changed, retry' USING ERRCODE = '40001';
        END IF;
        UPDATE public.edges e
           SET visibility = 'public', owner_group_id = m.g, co_owner_group_id = NULL
          FROM (SELECT x.id,
                       COALESCE(
                         CASE WHEN public.epigraph_edge_source_owned(x.source_type, x.target_type)
                              THEN NULLIF(NULLIF(s.g,
                                            '00000000-0000-0000-0000-000000000000'::uuid),
                                          '00000000-0000-0000-0000-00000000dead'::uuid)
                              WHEN public.epigraph_edge_writer_scope(x.source_type, x.target_type)
                                   AND EXISTS (SELECT 1 FROM public.groups wg
                                                WHERE wg.id = x.writer_group_id)
                              THEN x.writer_group_id END,
                         '00000000-0000-0000-0000-000000000000'::uuid) AS g
                  FROM public.edges x
                  CROSS JOIN LATERAL public.epigraph_node_tenancy(x.source_id, x.source_type) s
                  CROSS JOIN LATERAL public.epigraph_node_tenancy(x.target_id, x.target_type) t
                 WHERE x.id = ANY(v_edges)
                   AND s.v::text = 'public' AND t.v::text = 'public') m
         WHERE e.id = m.id;
        GET DIAGNOSTICS v_edges_public = ROW_COUNT;

        v_unread := EXISTS (
                SELECT 1 FROM public.workflows w
                 WHERE NOT w.id = ANY(v_rows)
                   AND w.canonical_name IN (SELECT m.canonical_name FROM public.workflows m
                                             WHERE m.id = ANY(v_go)))
            OR EXISTS (
                SELECT 1 FROM public.epigraph_workflow_plan_claims(v_go) p
                  JOIN public.claims c ON c.id = p.claim_id
                 WHERE NOT p.is_operation AND c.visibility::text = 'group'
                   AND NOT c.owner_group_id = ANY(v_readable));
        SELECT COALESCE(array_agg(b.id ORDER BY b.id), ARRAY[]::uuid[]) INTO v_runs
          FROM public.behavioral_executions b
         WHERE b.workflow_id = ANY(v_go) AND NOT b.reporter_owned;
        SELECT COALESCE(array_agg(r.id ORDER BY r.id), ARRAY[]::uuid[]) INTO v_reports
          FROM public.workflow_outcome_reports r
         WHERE r.workflow_id = ANY(v_go) AND NOT r.reporter_owned;
        INSERT INTO public.security_events (event_type, agent_id, success, details)
        VALUES ('workflow.publicized', v_principal, true,
                jsonb_build_object('workflow_ids', to_jsonb(v_go),
                                   'owner_group_ids', to_jsonb(v_owners),
                                   'reason', p_reason,
                                   'edges_widened', v_edges_public,
                                   'run_record_ids', to_jsonb(v_runs),
                                   'outcome_report_ids', to_jsonb(v_reports),
                                   'migration', 568, 'session_user', session_user::text));
        PERFORM pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true);
    END IF;

    RETURN QUERY
        SELECT w.id, w.canonical_name::text, w.generation::integer,
               CASE WHEN u.o = 'publicize' THEN 'publicized' ELSE u.o END,
               CASE WHEN u.o = 'refused_plan_private' THEN ARRAY(
                    SELECT DISTINCT p.claim_id
                      FROM public.epigraph_workflow_plan_claims(ARRAY[w.id]) p
                      JOIN public.claims c ON c.id = p.claim_id
                     WHERE NOT p.is_operation AND c.visibility::text = 'group'
                       AND c.owner_group_id = ANY(v_readable)
                     ORDER BY p.claim_id) ELSE ARRAY[]::uuid[] END,
               CASE WHEN u.o = 'publicize' THEN
                    (SELECT count(*) FROM public.behavioral_executions b
                      WHERE b.workflow_id = w.id AND NOT b.reporter_owned)
                  + (SELECT count(*) FROM public.workflow_outcome_reports r
                      WHERE r.workflow_id = w.id AND NOT r.reporter_owned)
                    ELSE 0 END,
               v_unread
          FROM unnest(v_out_ids, v_out) AS u(id, o)
          JOIN public.workflows w ON w.id = u.id
        UNION ALL
        SELECT i.id, NULL::text, NULL::integer, 'not_found', ARRAY[]::uuid[], 0::bigint,
               false
          FROM unnest(v_ids) AS i(id) WHERE NOT i.id = ANY(v_rows)
         ORDER BY 2, 3, 1;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_publicize_workflow_rows(uuid[], text) FROM PUBLIC;
COMMENT ON FUNCTION public.epigraph_publicize_workflow_rows(uuid[], text) IS
    'Migration 568: makes the rows of whole workflow lineages public, once every plan claim the '
    'caller reads is, with the edges between public ends. Same gate as epigraph_publicize_claims; '
    'one workflow.publicized audit row. A lineage that may not is answered with the reason and '
    'left as it was.';

-- ===================================================================
-- 2. THE AUDIT ROW IS THE DEFINER'S (396 section 2's rule)
-- ===================================================================

CREATE POLICY security_events_workflow_publicize_privileged ON public.security_events
    AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (
        lower(btrim(event_type)) <> 'workflow.publicized'
        OR ((SELECT public.epigraph_bypass()) AND created_at = pg_catalog.now())
        OR ((SELECT public.epigraph_definer_bypass()) AND created_at = pg_catalog.now()));

-- ===================================================================
-- 3. OWNERSHIP AND GRANTS
-- ===================================================================

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_publicize_workflow_rows(uuid[], text) '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 568 body stays '
                     'owned by the migrating role. Run `epigraph-tenancy-backfill verify` '
                     'before deploying.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_publicize_workflow_rows(uuid[], text) '
                'TO epigraph_app';
    END IF;
END $$;
