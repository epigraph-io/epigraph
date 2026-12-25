-- ===================================================================
-- 475-undo.sql: take migration 475 (when an author node may be given to a
-- group, and its edges following) back out, in ONE transaction, on the
-- migration (superuser) DSN.
--
-- READ FIRST: `epigraph-operator scope-authors` reads two of the functions this
-- drops and fails without them; no other binary does.
--
-- WHAT IT DOES:
--   * drops the triggers `agents_narrowing_guard` and
--     `agents_edges_follow_tenancy` and the functions
--     `epigraph_agents_narrowing_guard`, `epigraph_agent_edges_follow`,
--     `epigraph_agent_foreign_references` and `epigraph_agent_principal_reason`;
--   * drops 475's six indexes (section 0 of the migration);
--   * re-states 406's `epigraph_paper_edges_follow` and 368's
--     `epigraph_workflow_edges_follow` byte for byte (`CREATE OR REPLACE` keeps
--     their owner and ACL);
--   * REFUSES (55000), changing nothing, unless each of the two holds 475's
--     body or already the older one (a second run), and while 476 stands (the
--     table `agent_merges` exists): its two acts and its merge ask
--     `epigraph_agent_principal_reason`. Run 476-undo.sql first.
--
-- WHAT IT LEAVES: every author node a run narrowed, its new key, and every edge
-- as it stands; put the nodes back first with `reverse-scope-authors` if that
-- is wanted. A node moved or made public while 475 is undone leaves its edges'
-- tuples as they were, and a later re-apply re-meets none of them. 475's
-- `_sqlx_migrations` row. Re-introducing any of it is a NEW
-- migration, never a re-run of 475.
--
-- ORDER: run it BEFORE 470's, 406's, 405's and 368's undos, which refuse while
-- 475 stands. Also BEFORE any of these, which do not refuse: each drops a table
-- or a column that `epigraph_agent_principal_reason` reads, and while 475 stands
-- every later narrowing then fails (42P01 or 42703, nothing changed):
--   439, 431, 417, 398, 395, 376, 371, 366, 357, 356, 272, 263, 221, 166,
--   149, 130, 127, 125, 124.
-- Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE r record; v_src text;
BEGIN
    IF to_regclass('public.agent_merges') IS NOT NULL THEN
        RAISE EXCEPTION '475-undo: migration 476 is in place. Run 476-undo.sql first; nothing '
                        'was changed'
              USING ERRCODE = '55000';
    END IF;
    FOR r IN SELECT * FROM (VALUES
        ('public.epigraph_paper_edges_follow()',
         ARRAY['6f2f9aa5b0997857eeeb1c38f9c357df', '7d9f1f46d9c1fb11ab25d11624d349ea']),
        ('public.epigraph_workflow_edges_follow()',
         ARRAY['464606f1a5c70c667be59d108f0d5182', 'f10e201ffbc66c8196a7b1383d26c701'])) AS x(sig, md5s)
    LOOP
        SELECT p.prosrc INTO v_src
          FROM pg_catalog.pg_proc p
         WHERE p.oid = pg_catalog.to_regprocedure(r.sig);
        IF v_src IS NULL OR pg_catalog.md5(v_src) <> ALL (r.md5s) THEN
            RAISE EXCEPTION '475-undo: % is absent or its body is neither 475''s nor the one '
                            '475 replaced; undo the later migration first; nothing was changed',
                            r.sig
                USING ERRCODE = '55000';
        END IF;
    END LOOP;
END $$;

DROP TRIGGER IF EXISTS agents_narrowing_guard ON public.agents;
DROP TRIGGER IF EXISTS agents_edges_follow_tenancy ON public.agents;
DROP FUNCTION IF EXISTS public.epigraph_agents_narrowing_guard();
DROP FUNCTION IF EXISTS public.epigraph_agent_edges_follow();
DROP FUNCTION IF EXISTS public.epigraph_agent_foreign_references(uuid, uuid);
DROP FUNCTION IF EXISTS public.epigraph_agent_principal_reason(uuid);
DROP INDEX IF EXISTS public.idx_mass_functions_source_agent;
DROP INDEX IF EXISTS public.idx_mass_functions_retracted_by;
DROP INDEX IF EXISTS public.idx_claims_retired_by;
DROP INDEX IF EXISTS public.idx_claims_candidate_decided_by;
DROP INDEX IF EXISTS public.idx_edges_candidate_decided_by;
DROP INDEX IF EXISTS public.idx_privatization_audit_actor;

-- 406's body, verbatim.
CREATE OR REPLACE FUNCTION public.epigraph_paper_edges_follow()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT public.epigraph_definer_bypass() THEN
        RAISE EXCEPTION 'epigraph tenancy: a paper''s edge re-meet requires a '
                        'maintenance-role owner; refusing to run RLS-filtered'
              USING ERRCODE = '42501';
    END IF;
    UPDATE public.edges e
       SET owner_group_id    = m.g,
           visibility        = m.v,
           co_owner_group_id = m.co
      FROM (
        SELECT mm.id, d.g, mm.v, d.co
          FROM (
        SELECT DISTINCT e2.id, e2.dg, e2.dco,
               CASE WHEN s.v = 'public' AND t.v = 'public'
                         THEN '00000000-0000-0000-0000-000000000000'::uuid
                    WHEN s.v = 'public' THEN t.g
                    WHEN t.v = 'public' THEN s.g
                    ELSE s.g END AS g,
               CASE WHEN s.v = 'public' AND t.v = 'public'
                         THEN 'public'::character varying(16)
                    ELSE 'group'::character varying(16) END AS v,
               CASE WHEN s.v = 'group' AND t.v = 'group' AND s.g <> t.g
                         THEN t.g
                    ELSE NULL END AS co
          FROM (SELECT x.id, x.source_id, x.source_type, x.target_id, x.target_type,
                       x.declared_owner_group_id AS dg, x.declared_co_owner_group_id AS dco
                  FROM public.edges x
                 WHERE x.source_id = NEW.id AND x.source_type = 'paper'
                UNION
                SELECT x.id, x.source_id, x.source_type, x.target_id, x.target_type,
                       x.declared_owner_group_id AS dg, x.declared_co_owner_group_id AS dco
                  FROM public.edges x
                 WHERE x.target_id = NEW.id AND x.target_type = 'paper') e2
          LEFT JOIN public.claims   sc ON e2.source_type = 'claim'    AND sc.id = e2.source_id
          LEFT JOIN public.evidence se ON e2.source_type = 'evidence' AND se.id = e2.source_id
          LEFT JOIN public.workflows sw ON e2.source_type = 'workflow' AND sw.id = e2.source_id
          LEFT JOIN public.papers    sa ON e2.source_type = 'paper'    AND sa.id = e2.source_id
          LEFT JOIN public.frames       sf ON e2.source_type = 'frame'       AND sf.id = e2.source_id
          LEFT JOIN public.contexts     sx ON e2.source_type = 'context'     AND sx.id = e2.source_id
          LEFT JOIN public.perspectives sp ON e2.source_type = 'perspective' AND sp.id = e2.source_id
          LEFT JOIN public.communities  sm ON e2.source_type = 'community'   AND sm.id = e2.source_id
          LEFT JOIN public.claims   tc ON e2.target_type = 'claim'    AND tc.id = e2.target_id
          LEFT JOIN public.evidence te ON e2.target_type = 'evidence' AND te.id = e2.target_id
          LEFT JOIN public.workflows tw ON e2.target_type = 'workflow' AND tw.id = e2.target_id
          LEFT JOIN public.papers    ta ON e2.target_type = 'paper'    AND ta.id = e2.target_id
          LEFT JOIN public.frames       tf ON e2.target_type = 'frame'       AND tf.id = e2.target_id
          LEFT JOIN public.contexts     tx ON e2.target_type = 'context'     AND tx.id = e2.target_id
          LEFT JOIN public.perspectives tp ON e2.target_type = 'perspective' AND tp.id = e2.target_id
          LEFT JOIN public.communities  tm ON e2.target_type = 'community'   AND tm.id = e2.target_id
          CROSS JOIN LATERAL (
            SELECT COALESCE(sc.owner_group_id, se.owner_group_id, sw.owner_group_id,
                            sa.owner_group_id, sf.owner_group_id, sx.owner_group_id, sp.owner_group_id,
                            sm.owner_group_id,
                            '00000000-0000-0000-0000-000000000000'::uuid) AS g,
                   COALESCE(sc.visibility, se.visibility, sw.visibility,
                            sa.visibility, sf.visibility, sx.visibility, sp.visibility, sm.visibility,
                            'public'::character varying(16)) AS v) s
          CROSS JOIN LATERAL (
            SELECT COALESCE(tc.owner_group_id, te.owner_group_id, tw.owner_group_id,
                            ta.owner_group_id, tf.owner_group_id, tx.owner_group_id, tp.owner_group_id,
                            tm.owner_group_id,
                            '00000000-0000-0000-0000-000000000000'::uuid) AS g,
                   COALESCE(tc.visibility, te.visibility, tw.visibility,
                            ta.visibility, tf.visibility, tx.visibility, tp.visibility, tm.visibility,
                            'public'::character varying(16)) AS v) t
          ) mm
          CROSS JOIN LATERAL public.epigraph_edge_declared_meet(mm.dg, mm.dco, mm.v, mm.g, mm.co) d
      ) m
     WHERE e.id = m.id
       AND m.g IS NOT NULL
       AND m.v = 'group'
       AND (e.owner_group_id, e.visibility, e.co_owner_group_id)
           IS DISTINCT FROM (m.g, m.v, m.co);
    RETURN NULL;
END $$;

-- 368's body, verbatim.
CREATE OR REPLACE FUNCTION public.epigraph_workflow_edges_follow()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT public.epigraph_definer_bypass() THEN
        RAISE EXCEPTION 'epigraph tenancy: a workflow''s edge re-meet requires a '
                        'maintenance-role owner; refusing to run RLS-filtered'
              USING ERRCODE = '42501';
    END IF;
    -- A privileged SESSION that re-meets the row's edges itself, on the same
    -- transaction, says so (section 1, item 2): `reown-workflows`, whose
    -- census accounts for every edge write it makes. `epigraph_bypass()`
    -- reads session_user, so no application session can opt out, through a
    -- definer or otherwise.
    -- The marker must name THIS transaction (section 1, item 2), so a
    -- session-, role- or connection-level setting never opts out.
    IF public.epigraph_bypass()
       AND pg_catalog.current_setting('epigraph.workflow_edges_remeet_xact', true)
           = pg_catalog.pg_current_xact_id()::text THEN
        RETURN NULL;
    END IF;
    -- 354's arm (d) statement, byte for byte but for `e2`: the edges with the
    -- changed row as a `workflow` endpoint, found by two equi-joins (122,
    -- OB6), instead of the edges touching the changed claims.
    UPDATE public.edges e
       SET owner_group_id    = m.g,
           visibility        = m.v,
           co_owner_group_id = m.co
      FROM (
        SELECT mm.id, d.g, mm.v, d.co
          FROM (
        SELECT DISTINCT e2.id, e2.dg, e2.dco,
               CASE WHEN s.v = 'public' AND t.v = 'public'
                         THEN '00000000-0000-0000-0000-000000000000'::uuid
                    WHEN s.v = 'public' THEN t.g
                    WHEN t.v = 'public' THEN s.g
                    ELSE s.g END AS g,
               CASE WHEN s.v = 'public' AND t.v = 'public'
                         THEN 'public'::character varying(16)
                    ELSE 'group'::character varying(16) END AS v,
               CASE WHEN s.v = 'group' AND t.v = 'group' AND s.g <> t.g
                         THEN t.g
                    ELSE NULL END AS co
          FROM (SELECT x.id, x.source_id, x.source_type, x.target_id, x.target_type,
                       x.declared_owner_group_id AS dg, x.declared_co_owner_group_id AS dco
                  FROM public.edges x
                 WHERE x.source_id = NEW.id AND x.source_type = 'workflow'
                UNION
                SELECT x.id, x.source_id, x.source_type, x.target_id, x.target_type,
                       x.declared_owner_group_id AS dg, x.declared_co_owner_group_id AS dco
                  FROM public.edges x
                 WHERE x.target_id = NEW.id AND x.target_type = 'workflow') e2
          LEFT JOIN public.claims   sc ON e2.source_type = 'claim'    AND sc.id = e2.source_id
          LEFT JOIN public.evidence se ON e2.source_type = 'evidence' AND se.id = e2.source_id
          LEFT JOIN public.workflows sw ON e2.source_type = 'workflow' AND sw.id = e2.source_id
          LEFT JOIN public.papers    sa ON e2.source_type = 'paper'    AND sa.id = e2.source_id
          LEFT JOIN public.frames       sf ON e2.source_type = 'frame'       AND sf.id = e2.source_id
          LEFT JOIN public.contexts     sx ON e2.source_type = 'context'     AND sx.id = e2.source_id
          LEFT JOIN public.perspectives sp ON e2.source_type = 'perspective' AND sp.id = e2.source_id
          LEFT JOIN public.communities  sm ON e2.source_type = 'community'   AND sm.id = e2.source_id
          LEFT JOIN public.claims   tc ON e2.target_type = 'claim'    AND tc.id = e2.target_id
          LEFT JOIN public.evidence te ON e2.target_type = 'evidence' AND te.id = e2.target_id
          LEFT JOIN public.workflows tw ON e2.target_type = 'workflow' AND tw.id = e2.target_id
          LEFT JOIN public.papers    ta ON e2.target_type = 'paper'    AND ta.id = e2.target_id
          LEFT JOIN public.frames       tf ON e2.target_type = 'frame'       AND tf.id = e2.target_id
          LEFT JOIN public.contexts     tx ON e2.target_type = 'context'     AND tx.id = e2.target_id
          LEFT JOIN public.perspectives tp ON e2.target_type = 'perspective' AND tp.id = e2.target_id
          LEFT JOIN public.communities  tm ON e2.target_type = 'community'   AND tm.id = e2.target_id
          CROSS JOIN LATERAL (
            SELECT COALESCE(sc.owner_group_id, se.owner_group_id, sw.owner_group_id,
                            sa.owner_group_id, sf.owner_group_id, sx.owner_group_id, sp.owner_group_id,
                            sm.owner_group_id,
                            '00000000-0000-0000-0000-000000000000'::uuid) AS g,
                   COALESCE(sc.visibility, se.visibility, sw.visibility,
                            sa.visibility, sf.visibility, sx.visibility, sp.visibility, sm.visibility,
                            'public'::character varying(16)) AS v) s
          CROSS JOIN LATERAL (
            SELECT COALESCE(tc.owner_group_id, te.owner_group_id, tw.owner_group_id,
                            ta.owner_group_id, tf.owner_group_id, tx.owner_group_id, tp.owner_group_id,
                            tm.owner_group_id,
                            '00000000-0000-0000-0000-000000000000'::uuid) AS g,
                   COALESCE(tc.visibility, te.visibility, tw.visibility,
                            ta.visibility, tf.visibility, tx.visibility, tp.visibility, tm.visibility,
                            'public'::character varying(16)) AS v) t
          ) mm
          CROSS JOIN LATERAL public.epigraph_edge_declared_meet(mm.dg, mm.dco, mm.v, mm.g, mm.co) d
      ) m
     WHERE e.id = m.id
       AND m.g IS NOT NULL
       AND m.v = 'group'
       AND NOT (e.visibility = 'group' AND m.v = 'public')
       AND (e.owner_group_id, e.visibility, e.co_owner_group_id)
           IS DISTINCT FROM (m.g, m.v, m.co);
    RETURN NULL;
END $$;

COMMIT;
