-- ===================================================================
-- 491-precheck.sql: list every function migration 491 would REFUSE, before
-- migrating. Read-only; run it on any DSN that can read `pg_proc`.
--
-- 491 moves 14 SECURITY DEFINER functions to `pg_catalog, pg_temp`, and only
-- from the body (md5 of `prosrc`) and the path it was written against. It
-- refuses (55000, nothing changed, nothing recorded) if one of them is absent,
-- is not SECURITY DEFINER, or has another body or path.
--
-- WITH 459 APPLIED, expect no row.
--
-- BEFORE 459 (a database at 440 to 458), expect exactly these five, which 459
-- re-states and 491 expects at 459's bodies:
--   public.epigraph_agent_prompt_history(uuid)
--   public.epigraph_record_legacy_succession(uuid, uuid, text, text)
--   public.epigraph_register_agent_identity(bytea, uuid, text, text, text, bytea, jsonb)
--   public.epigraph_role_agents_follow_lineage()
--   public.epigraph_role_derived_memberships(uuid, timestamp with time zone)
-- They go away when 459 is applied, which a run in number order does before 491.
--
-- ANY OTHER NAME IS DRIFT, and so is one of the five with 459 applied: a body
-- or path the repository's migrations do not produce. STOP the deploy.
--
-- The second query lists each trigger function on a table of `public` that
-- pins no path. Expect no row there, before or after 459 (the migrations pin every one). 491
-- does not refuse on it, but such a function runs on the path of the statement
-- that fires it, so one that 491's functions fire stops finding unqualified
-- names of `public`: pin its path before migrating.
--
-- NOT SHOWN HERE: ownership. The migrating login must be a superuser or a
-- member of `epigraph_maintenance`, which owns all 14; otherwise 491 fails with
-- 42501 (`must be owner of function ..`) and changes nothing.
-- ===================================================================
SELECT t.sig, t.md5 AS expected_md5, t.old_path AS expected_path,
       pg_catalog.md5(p.prosrc) AS found_md5, c.path AS found_path, p.prosecdef
  FROM (VALUES
        ('public.epigraph_agent_prompt_history(uuid)',
         'a1206ba3f0f994b4631da8ffef326513', 'public, pg_temp'),
        ('public.epigraph_attach_agent_to_role(text, uuid, timestamp with time zone, timestamp with time zone, text)',
         'bed63883c8e54225b990bd3e4e951a95', 'public, pg_temp'),
        ('public.epigraph_claims_require_operator_binding()',
         'fee74ff3aaf9d12add3fd7eaf663fc0f', 'public, pg_temp'),
        ('public.epigraph_foreign_belief_cache(uuid, double precision, double precision, double precision, double precision, double precision, uuid)',
         '5fee4545a4714d7babf3ddc68a409ede', 'pg_catalog, public, pg_temp'),
        ('public.epigraph_inherit_tenancy_stmt()',
         '430e2dd11ac2fe9e2b06dbb577b2569f', 'public, pg_temp'),
        ('public.epigraph_operator_writes_group(uuid, uuid)',
         '5ed9bc0ec585738da04be339bfee3a29', 'public, pg_temp'),
        ('public.epigraph_propagate_tenancy()',
         '966f36d063494fb3a86fa3f7221ea894', 'public, pg_temp'),
        ('public.epigraph_record_cascade_deferral(text, uuid, uuid, uuid, uuid[], jsonb, text)',
         'b54528fc125f2f9a706485397a404ccb', 'pg_catalog, public, pg_temp'),
        ('public.epigraph_record_legacy_succession(uuid, uuid, text, text)',
         'a34642cbcb4bbca9fd7ee0af46221629', 'public, pg_temp'),
        ('public.epigraph_register_agent_identity(bytea, uuid, text, text, text, bytea, jsonb)',
         '7070fc3b2a62d7a856bff156beb456d2', 'public, pg_temp'),
        ('public.epigraph_require_writer_scope(uuid, uuid)',
         'bb4f779a0dcee9b1b8e0a4873a54c664', 'public, pg_temp'),
        ('public.epigraph_role_agent_may_run(uuid)',
         'a7963aa58fadeff3f76af83cac9cd7b9', 'public, pg_temp'),
        ('public.epigraph_role_agents_follow_lineage()',
         '86449ba503d57f58425d80bb4cd6addd', 'public, pg_temp'),
        ('public.epigraph_role_derived_memberships(uuid, timestamp with time zone)',
         'c4371803ed4d3b21184f899ca4800118', 'public, pg_temp'))
       AS t(sig, md5, old_path)
  LEFT JOIN pg_catalog.pg_proc p ON p.oid = pg_catalog.to_regprocedure(t.sig)
  LEFT JOIN LATERAL (SELECT pg_catalog.substr(e, 13) AS path
                       FROM pg_catalog.unnest(p.proconfig) AS e
                      WHERE e LIKE 'search_path=%' LIMIT 1) AS c ON true
 WHERE pg_catalog.md5(p.prosrc) IS DISTINCT FROM t.md5
    OR c.path IS DISTINCT FROM t.old_path
    OR p.prosecdef IS DISTINCT FROM true
 ORDER BY t.sig;

SELECT p.oid::pg_catalog.regprocedure::pg_catalog.text AS sig,
       pg_catalog.string_agg(DISTINCT t.tgrelid::pg_catalog.regclass::pg_catalog.text, ', ')
           AS fired_by
  FROM pg_catalog.pg_trigger t
  JOIN pg_catalog.pg_proc p ON p.oid = t.tgfoid
  JOIN pg_catalog.pg_language l ON l.oid = p.prolang
  JOIN pg_catalog.pg_class r ON r.oid = t.tgrelid
 WHERE NOT t.tgisinternal AND l.lanname NOT IN ('c', 'internal')
   AND r.relnamespace = 'public'::pg_catalog.regnamespace
   AND NOT EXISTS (SELECT 1 FROM pg_catalog.unnest(p.proconfig) AS e
                    WHERE e LIKE 'search_path=%')
 GROUP BY p.oid
 ORDER BY 1;
