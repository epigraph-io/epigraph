-- 475: narrowing an author node (backlog 34864fb5, PR D)
--
-- Since 405 a team or private ingest writes its authors as nodes of its own
-- group. Older author nodes are public. This file states when an `agents` row
-- may be given a group, and has the edges on it follow.
--
-- WHAT IT ADDS
-- 1. `epigraph_agent_principal_reason(agent)`: why an agent is a PRINCIPAL
--    (somebody who holds something here or has acted here), or NULL. Read by
--    the guard and by `epigraph-operator scope-authors`, so both ask one rule.
-- 2. `epigraph_agent_foreign_references(agent, group)`: how many edges and rows
--    of any other group, or of the public, name the node.
-- 3. `epigraph_agents_narrowing_guard()`, trigger `agents_narrowing_guard`:
--      AGN01 the row is a principal, whatever its key kind;
--      AGN02 something outside the new group names it, or the row is moved from
--            one group to another outside a widening act.
--    Making a group's node public passes. A move between groups passes only
--    while `epigraph.author_widening_act` is `<transaction id>:<agent id>`
--    (406's shape): the act that moves the node re-meets what names it. That
--    setting switches off AGN02 for a MOVE only, never AGN01, and never the
--    count for a public node. A change of `scoped_name_key` alone passes.
--    The application role holds no UPDATE on either column (118).
-- 4. `epigraph_agent_edges_follow()`, trigger `agents_edges_follow_tenancy`:
--    406's rule for papers. The edges on the node are re-met in the same
--    statement; it narrows or moves, and never makes an edge public. A declared
--    edge is settled by 470's `agents_declared_edges_follow`, which fires first
--    (by name), and this one agrees with it.
-- 5. `epigraph_paper_edges_follow()` (406) and `epigraph_workflow_edges_follow()`
--    (368) re-stated: each joined the endpoint tables itself and had no arm for
--    an author node, an experiment, a result or an analysis, so moving a paper
--    or a workflow dropped such an endpoint's group from the edge. All three
--    followers read `epigraph_node_tenancy`, so a new arm there reaches them.
--    The meet, the declared meet, 368's opt-out, the owners and the ACLs are
--    unchanged.
--
-- WHAT COUNTS AS A PRINCIPAL. Of the columns that reference `agents`, those
-- that show an identity, a key, a membership or an act. NOT counted: `events`
-- (every public agent's own registration is one), `agent_state_history`,
-- `agent_spans`, `agent_capabilities`, `recall_events`, `security_events`,
-- `tasks`, `activities`, `source_artifacts` and `webhook_subscriptions`
-- (telemetry and assignments), and the plan, audit, elevation and withdrawal
-- records, which only a member or a role holder (counted) can cause.
--
-- WHAT COUNTS AS A REFERENCE. 406's rule, in force or retracted: an edge that
-- names another group as owner or co-owner, or whose other end is public or
-- another group's. And: an edge DECLARED to another group (a held edge's tuple
-- does not show it); a live `agent_identity_links` row of the node; an agent
-- whose parent the node is, unless it is a node of the same group. A group's
-- own private edge to another public agent does not count. A public edge onto a
-- row of the new group does not count either: it is older than its endpoint's
-- tenancy, and the follow narrows it.
--
-- LIMITS
--   * No row is changed here; `scope-authors` does that, by an operator.
--   * An edge written while the narrowing is uncommitted reads the node as
--     public, as every edge write reads the committed state. `scope-authors`
--     locks `edges` against writers; another writer of these columns must too.
--   * The `agent.registered` event of a public author node keeps its name.
--
-- DEPLOY ORDER: none against the binaries.
-- UNDO: `docs/runbooks/475-undo.sql`, before 470's, 406's, 405's and 368's.
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE r record; v_src text;
BEGIN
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
            RAISE EXCEPTION '475: % is absent or its body is not the one this migration was '
                            'written over; nothing was changed', r.sig
                USING ERRCODE = '55000';
        END IF;
    END LOOP;
END $$;

-- ===================================================================
-- 1. WHO IS A PRINCIPAL
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_agent_principal_reason(p_agent uuid)
RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT public.epigraph_definer_bypass() THEN
        RAISE EXCEPTION 'epigraph tenancy: the principal test requires a maintenance-role '
                        'owner; refusing to run RLS-filtered'
              USING ERRCODE = '42501';
    END IF;
    RETURN CASE
        WHEN EXISTS (SELECT 1 FROM public.agents x
                      WHERE x.id = p_agent AND x.key_kind <> 'seed-derived')
            THEN 'the holder of its own key'
        WHEN EXISTS (SELECT 1 FROM public.agents x
                      WHERE x.id = p_agent AND x.agent_type = 'role')
            THEN 'a role node'
        WHEN EXISTS (SELECT 1 FROM public.system_agents x WHERE x.agent_id = p_agent)
            THEN 'a registered system identity'
        WHEN EXISTS (SELECT 1 FROM public.oauth_clients x WHERE x.agent_id = p_agent)
            THEN 'an OAuth principal'
        WHEN EXISTS (SELECT 1 FROM public.human_operators x WHERE x.agent_id = p_agent)
            THEN 'a registered person'
        WHEN EXISTS (SELECT 1 FROM public.operator_links x WHERE x.agent_id = p_agent OR x.operator_id = p_agent)
            THEN 'an end of an operator link'
        WHEN EXISTS (SELECT 1 FROM public.author_binding_clients x WHERE x.agent_id = p_agent OR x.operator_id = p_agent)
            THEN 'an end of an author binding'
        WHEN EXISTS (SELECT 1 FROM public.group_memberships x WHERE x.agent_id = p_agent)
            THEN 'a member of a group'
        WHEN EXISTS (SELECT 1 FROM public.platform_roles x WHERE x.role_node_id = p_agent)
            THEN 'a role node'
        WHEN EXISTS (SELECT 1 FROM public.role_assignments x WHERE x.holder_person_id = p_agent OR x.granted_by = p_agent)
            THEN 'a role''s holder or grantor'
        WHEN EXISTS (SELECT 1 FROM public.role_agents x WHERE x.agent_id = p_agent)
            THEN 'an agent attached to a role'
        WHEN EXISTS (SELECT 1 FROM public.instance_admins x WHERE x.agent_id = p_agent)
            THEN 'an instance admin'
        WHEN EXISTS (SELECT 1 FROM public.agent_keys x WHERE x.agent_id = p_agent)
            THEN 'the holder of a key'
        WHEN EXISTS (SELECT 1 FROM public.agent_scopes x WHERE x.agent_id = p_agent)
            THEN 'an agent with declared scopes'
        WHEN EXISTS (SELECT 1 FROM public.agent_prompt_snapshots x WHERE x.agent_id = p_agent)
            THEN 'a host-registered agent identity'
        WHEN EXISTS (SELECT 1 FROM public.agent_succession x WHERE x.child_agent_id = p_agent OR x.parent_agent_id = p_agent)
            THEN 'an agent in a succession'
        WHEN EXISTS (SELECT 1 FROM public.person_authenticators x WHERE x.person_agent_id = p_agent)
            THEN 'the holder of an authenticator'
        WHEN EXISTS (SELECT 1 FROM public.agent_identity_links x WHERE x.human_agent_id = p_agent)
            THEN 'the person an author record is linked to'
        WHEN EXISTS (SELECT 1 FROM public.claims x WHERE x.agent_id = p_agent)
            THEN 'the author of a claim'
        WHEN EXISTS (SELECT 1 FROM public.claims x WHERE x.signer_id = p_agent)
            THEN 'the signer of a claim'
        WHEN EXISTS (SELECT 1 FROM public.evidence x WHERE x.signer_id = p_agent)
            THEN 'the signer of evidence'
        WHEN EXISTS (SELECT 1 FROM public.edges x WHERE x.signer_id = p_agent)
            THEN 'the signer of an edge'
        WHEN EXISTS (SELECT 1 FROM public.claim_encryption x WHERE x.pre_seal_signer_id = p_agent)
            THEN 'the signer of a sealed claim'
        WHEN EXISTS (SELECT 1 FROM public.evidence_encryption x WHERE x.pre_seal_signer_id = p_agent)
            THEN 'the signer of sealed evidence'
        WHEN EXISTS (SELECT 1 FROM public.claim_signature_revocations x WHERE x.previous_signer_id = p_agent OR x.revoked_by = p_agent)
            THEN 'the signer or revoker of a withdrawn signature'
        WHEN EXISTS (SELECT 1 FROM public.mass_functions x WHERE x.source_agent_id = p_agent)
            THEN 'the source of a belief input'
        WHEN EXISTS (SELECT 1 FROM public.challenges x WHERE x.challenger_id = p_agent OR x.resolved_by = p_agent)
            THEN 'the author or resolver of a challenge'
        WHEN EXISTS (SELECT 1 FROM public.analyses x WHERE x.agent_id = p_agent)
            THEN 'the author of an analysis'
        WHEN EXISTS (SELECT 1 FROM public.experiments x WHERE x.created_by = p_agent)
            THEN 'the author of an experiment'
        WHEN EXISTS (SELECT 1 FROM public.perspectives x WHERE x.owner_agent_id = p_agent)
            THEN 'the owner of a perspective'
        WHEN EXISTS (SELECT 1 FROM public.paper_ingest_records x WHERE x.ingested_by = p_agent OR x.human_id = p_agent)
            THEN 'the principal of an ingest'
        WHEN EXISTS (SELECT 1 FROM public.workflow_executions x WHERE x.created_by = p_agent)
            THEN 'the author of a workflow run'
        ELSE NULL
    END;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_agent_principal_reason(uuid) FROM PUBLIC;
COMMENT ON FUNCTION public.epigraph_agent_principal_reason(uuid) IS
    'Migration 475: why an agent is a principal (what it holds or has done), or NULL for a plain '
    'author node. Read by agents_narrowing_guard and epigraph-operator scope-authors.';

-- ===================================================================
-- 2. WHAT NAMES THE NODE FROM OUTSIDE A GROUP
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_agent_foreign_references(p_agent uuid, p_owner uuid)
RETURNS bigint
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_edges bigint; v_links bigint; v_children bigint;
BEGIN
    IF NOT public.epigraph_definer_bypass() THEN
        RAISE EXCEPTION 'epigraph tenancy: the reference count requires a maintenance-role '
                        'owner; refusing to run RLS-filtered'
              USING ERRCODE = '42501';
    END IF;
    SELECT count(*) INTO v_edges
      FROM (SELECT e.visibility AS ev,
                   ARRAY[e.owner_group_id, e.co_owner_group_id, e.declared_owner_group_id,
                         e.declared_co_owner_group_id] AS named,
                   CASE WHEN e.source_type = 'agent' AND e.source_id = p_agent
                        THEN e.target_id ELSE e.source_id END AS other_id,
                   CASE WHEN e.source_type = 'agent' AND e.source_id = p_agent
                        THEN e.target_type ELSE e.source_type END AS other_type
              FROM public.edges e
             WHERE (e.source_type = 'agent' AND e.source_id = p_agent)
                OR (e.target_type = 'agent' AND e.target_id = p_agent)) i
      CROSS JOIN LATERAL (
          SELECT n.g, n.v
            FROM public.epigraph_node_tenancy(i.other_id, i.other_type) n LIMIT 1) o
     WHERE EXISTS (SELECT 1 FROM unnest(i.named) x(g)
                    WHERE x.g IS NOT NULL AND x.g <> p_owner
                      AND x.g NOT IN ('00000000-0000-0000-0000-000000000000'::uuid,
                                      '00000000-0000-0000-0000-00000000dead'::uuid))
        OR (o.v = 'group' AND o.g IS DISTINCT FROM p_owner)
        OR (o.v = 'public' AND (i.ev = 'public' OR i.other_type <> 'agent'));
    SELECT count(*) INTO v_links
      FROM public.agent_identity_links l
     WHERE l.ingest_agent_id = p_agent AND l.revoked_at IS NULL;
    SELECT count(*) INTO v_children
      FROM public.agents a
     WHERE a.parent_agent_id = p_agent AND a.scope_group_id IS DISTINCT FROM p_owner;
    RETURN v_edges + v_links + v_children;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_agent_foreign_references(uuid, uuid) FROM PUBLIC;
COMMENT ON FUNCTION public.epigraph_agent_foreign_references(uuid, uuid) IS
    'Migration 475: how many edges and rows of any group but p_owner, or of the public, name the '
    'agent. Read by agents_narrowing_guard and epigraph-operator scope-authors.';

-- ===================================================================
-- 3. THE NARROWING GUARD
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_agents_narrowing_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_reason text; v_refs bigint;
BEGIN
    -- The key alone changed, or the row ends public.
    IF NEW.scope_group_id IS NOT DISTINCT FROM OLD.scope_group_id
       OR NEW.scope_group_id IS NULL THEN
        RETURN NEW;
    END IF;
    v_reason := public.epigraph_agent_principal_reason(NEW.id);
    IF v_reason IS NOT NULL THEN
        RAISE EXCEPTION 'AGN01: agent % is a principal (%), not a plain author node; only an '
                        'author node is given to a group; nothing was changed', NEW.id, v_reason
            USING ERRCODE = '42501';
    END IF;
    IF OLD.scope_group_id IS NOT NULL THEN
        IF COALESCE(pg_catalog.current_setting('epigraph.author_widening_act', true)
                        = pg_catalog.pg_current_xact_id()::text || ':' || NEW.id::text,
                    false) THEN
            RETURN NEW;
        END IF;
        RAISE EXCEPTION 'AGN02: author node % is another group''s; it moves to a group only '
                        'with the act that shares its work; nothing was changed', NEW.id
            USING ERRCODE = '42501';
    END IF;
    v_refs := public.epigraph_agent_foreign_references(NEW.id, NEW.scope_group_id);
    IF v_refs > 0 THEN
        RAISE EXCEPTION 'AGN02: author node % is named by % edge(s) or row(s) outside group %; '
                        'a node is narrowed only while nothing outside its new group names it; '
                        'nothing was changed', NEW.id, v_refs, NEW.scope_group_id
            USING ERRCODE = '42501',
                  HINT = 'Leave the node public, or re-tenant what names it first.';
    END IF;
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_agents_narrowing_guard() FROM PUBLIC;

DROP TRIGGER IF EXISTS agents_narrowing_guard ON public.agents;
CREATE TRIGGER agents_narrowing_guard
    BEFORE UPDATE OF scope_group_id, scoped_name_key ON public.agents
    FOR EACH ROW
    WHEN (OLD.scope_group_id IS DISTINCT FROM NEW.scope_group_id
          OR OLD.scoped_name_key IS DISTINCT FROM NEW.scoped_name_key)
    EXECUTE FUNCTION public.epigraph_agents_narrowing_guard();

-- ===================================================================
-- 4. THE EDGES FOLLOW A RE-TENANTED AUTHOR NODE
-- ===================================================================
-- Named outside the `%_inherit_tenancy` pattern, as 406's: that pattern's
-- count is a locked decision (D1), so the boot check does not cover it.
CREATE OR REPLACE FUNCTION public.epigraph_agent_edges_follow()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT public.epigraph_definer_bypass() THEN
        RAISE EXCEPTION 'epigraph tenancy: an author node''s edge re-meet requires a '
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
                 WHERE x.source_id = NEW.id AND x.source_type = 'agent'
                UNION
                SELECT x.id, x.source_id, x.source_type, x.target_id, x.target_type,
                       x.declared_owner_group_id AS dg, x.declared_co_owner_group_id AS dco
                  FROM public.edges x
                 WHERE x.target_id = NEW.id AND x.target_type = 'agent') e2
          -- LIMIT 1: each function is estimated at 1000 rows (470, section A).
          CROSS JOIN LATERAL (
            SELECT n.g, n.v
              FROM public.epigraph_node_tenancy(e2.source_id, e2.source_type) n LIMIT 1) s
          CROSS JOIN LATERAL (
            SELECT n.g, n.v
              FROM public.epigraph_node_tenancy(e2.target_id, e2.target_type) n LIMIT 1) t
          ) mm
          CROSS JOIN LATERAL (
            SELECT k.g, k.co
              FROM public.epigraph_edge_declared_meet(mm.dg, mm.dco, mm.v, mm.g, mm.co) k
             LIMIT 1) d
      ) m
     WHERE e.id = m.id
       AND m.g IS NOT NULL
       AND m.v = 'group'
       AND (e.owner_group_id, e.visibility, e.co_owner_group_id)
           IS DISTINCT FROM (m.g, m.v, m.co);
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_agent_edges_follow() FROM PUBLIC;

DROP TRIGGER IF EXISTS agents_edges_follow_tenancy ON public.agents;
CREATE TRIGGER agents_edges_follow_tenancy
    AFTER UPDATE OF scope_group_id ON public.agents
    FOR EACH ROW
    WHEN (OLD.scope_group_id IS DISTINCT FROM NEW.scope_group_id)
    EXECUTE FUNCTION public.epigraph_agent_edges_follow();

-- ===================================================================
-- 5. 406's AND 368's FOLLOWERS READ THE ORACLE
-- ===================================================================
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
          -- LIMIT 1: each function is estimated at 1000 rows (470, section A).
          CROSS JOIN LATERAL (
            SELECT n.g, n.v
              FROM public.epigraph_node_tenancy(e2.source_id, e2.source_type) n LIMIT 1) s
          CROSS JOIN LATERAL (
            SELECT n.g, n.v
              FROM public.epigraph_node_tenancy(e2.target_id, e2.target_type) n LIMIT 1) t
          ) mm
          CROSS JOIN LATERAL (
            SELECT k.g, k.co
              FROM public.epigraph_edge_declared_meet(mm.dg, mm.dco, mm.v, mm.g, mm.co) k
             LIMIT 1) d
      ) m
     WHERE e.id = m.id
       AND m.g IS NOT NULL
       AND m.v = 'group'
       AND (e.owner_group_id, e.visibility, e.co_owner_group_id)
           IS DISTINCT FROM (m.g, m.v, m.co);
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_paper_edges_follow() FROM PUBLIC;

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
    -- 368, section 1, item 2: a privileged SESSION that re-meets the row's
    -- edges itself, on this very transaction, says so (`reown-workflows`).
    IF public.epigraph_bypass()
       AND pg_catalog.current_setting('epigraph.workflow_edges_remeet_xact', true)
           = pg_catalog.pg_current_xact_id()::text THEN
        RETURN NULL;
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
                 WHERE x.source_id = NEW.id AND x.source_type = 'workflow'
                UNION
                SELECT x.id, x.source_id, x.source_type, x.target_id, x.target_type,
                       x.declared_owner_group_id AS dg, x.declared_co_owner_group_id AS dco
                  FROM public.edges x
                 WHERE x.target_id = NEW.id AND x.target_type = 'workflow') e2
          -- LIMIT 1: each function is estimated at 1000 rows (470, section A).
          CROSS JOIN LATERAL (
            SELECT n.g, n.v
              FROM public.epigraph_node_tenancy(e2.source_id, e2.source_type) n LIMIT 1) s
          CROSS JOIN LATERAL (
            SELECT n.g, n.v
              FROM public.epigraph_node_tenancy(e2.target_id, e2.target_type) n LIMIT 1) t
          ) mm
          CROSS JOIN LATERAL (
            SELECT k.g, k.co
              FROM public.epigraph_edge_declared_meet(mm.dg, mm.dco, mm.v, mm.g, mm.co) k
             LIMIT 1) d
      ) m
     WHERE e.id = m.id
       AND m.g IS NOT NULL
       AND m.v = 'group'
       AND (e.owner_group_id, e.visibility, e.co_owner_group_id)
           IS DISTINCT FROM (m.g, m.v, m.co);
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_workflow_edges_follow() FROM PUBLIC;

-- ===================================================================
-- 6. OWNERSHIP AND ACL of the definers (guarded on the roles, as 406's; the
--    guard is an invoker and stays the migrator's, as 406's does)
-- ===================================================================
DO $$
DECLARE f text;
BEGIN
    FOREACH f IN ARRAY ARRAY[
        'epigraph_agent_principal_reason(uuid)',
        'epigraph_agent_foreign_references(uuid, uuid)',
        'epigraph_agent_edges_follow()'] LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
            EXECUTE 'ALTER FUNCTION public.' || f || ' OWNER TO epigraph_maintenance';
        END IF;
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
            EXECUTE 'REVOKE EXECUTE ON FUNCTION public.' || f || ' FROM epigraph_app';
        END IF;
    END LOOP;
END $$;
