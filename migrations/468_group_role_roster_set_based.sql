-- 468_group_role_roster_set_based.sql
-- The group role roster derives a group's members as one set (backlog
-- 2fd92c55).
--
-- WHY
-- `epigraph_group_role_roster(group, at)` (165) called
-- `epigraph_role_derived_memberships(agent, at)` once per candidate: every
-- person who ever held a bound role, and every agent ever registered to one.
-- Each call answers for ALL of the agent's groups and starts the nested role
-- and operator helpers afresh, which costs tens of milliseconds, so the
-- roster of one group with a few hundred candidates took several seconds.
--
-- CHANGE (this one body)
-- The same rows in the same order, from one statement. The human's side is
-- still decided by the functions the derivation calls
-- (`epigraph_live_role_assignment`, `epigraph_operator_actor`,
-- `epigraph_allowlisted_operator`): no rule of theirs is repeated. The
-- attached-agents rule (179, 195, 249) is stated here as a set, and it is
-- the same rule read in the other direction:
--   * the derivation walks UP from one copy to the row made by name it came
--     from; here the chains are walked DOWN from the rows made by name;
--   * the derivation walks UP `agent_succession` from the agents on a chain
--     and refuses when it meets a detached row; here the detached agents are
--     walked DOWN, and a chain ends at a copy whose agent was reached.
-- Both walks visit a row once for the whole group. A chain has one role
-- (166's insert guard) and a row's `inherited_from` never changes, so
-- the two directions meet the same rows.
-- `ORDER BY` names the holder too: rows equal on agent and role had no
-- stated order before.
--
-- THE TWO BODIES MUST AGREE. A migration that re-states
-- `epigraph_role_derived_memberships` re-states this function with the same
-- delta. The precondition below refuses to apply over any derivation but
-- 459's, and `epigraph-db/tests/group_role_roster_set.rs` compares the two
-- over a named and a generated fixture and fails when the derivation's body
-- moves without this one being looked at again.
--
-- UNCHANGED: the signature, the refusal of any session but a maintenance one
-- (42501), the owner, the grants, the volatility, and 447's `search_path`
-- (`pg_catalog, pg_temp`; every public name below is qualified).
--
-- UNDO: `docs/runbooks/468-undo.sql`, BEFORE `459-undo.sql` (this body reads
-- 459's `context_key`).
--
-- DEPLOY: after 459. No binary depends on it.

SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_bad text;
BEGIN
    SELECT string_agg(f.sig || ' (md5 ' || COALESCE(md5(p.prosrc), 'absent') || ')', ', '
                      ORDER BY f.sig)
      INTO v_bad
      FROM (VALUES
              -- The body this file replaces: 165's.
              ('public.epigraph_group_role_roster(uuid, timestamptz)',
               '0888bf7d36bda2e4f49463e6b6de271d'),
              -- The rule this file states as a set: 459's.
              ('public.epigraph_role_derived_memberships(uuid, timestamptz)',
               'c4371803ed4d3b21184f899ca4800118')
           ) AS f(sig, expected)
      LEFT JOIN pg_catalog.pg_proc p ON p.oid = to_regprocedure(f.sig)
     WHERE md5(p.prosrc) IS DISTINCT FROM f.expected;
    IF v_bad IS NOT NULL THEN
        RAISE EXCEPTION '468: % is not the body 468 was written against; nothing was changed', v_bad
            USING ERRCODE = '55000',
                  HINT = 'Another migration re-stated it, or 165 or 459 is not applied. Apply a '
                         'reconciling migration that carries every delta instead of this one.';
    END IF;
END $$;

CREATE OR REPLACE FUNCTION public.epigraph_group_role_roster(p_group uuid, p_at timestamptz)
RETURNS TABLE (out_agent_id uuid, out_role text, out_holder uuid)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT (public.epigraph_bypass()
            OR EXISTS (SELECT 1 FROM pg_catalog.pg_roles r
                        WHERE r.rolname = session_user AND r.rolsuper)) THEN
        RAISE EXCEPTION 'epigraph_group_role_roster: only a maintenance session reads a role '
                        'roster' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY
    WITH RECURSIVE holders AS MATERIALIZED (
        SELECT DISTINCT ra.holder_person_id AS h
          FROM public.role_assignments ra
          JOIN public.group_role_bindings b ON b.role = ra.role AND b.group_id = p_group
         WHERE ra.holder_person_id IS NOT NULL
    ), candidates AS MATERIALIZED (
        SELECT hs.h AS agent, hs.h AS holder FROM holders hs
        UNION
        SELECT l.agent_id, l.operator_id
          FROM public.operator_links l JOIN holders hs ON hs.h = l.operator_id
        UNION
        SELECT r.agent_id, r.operator_id
          FROM public.author_binding_clients r JOIN holders hs ON hs.h = r.operator_id
    ), bound AS MATERIALIZED (
        -- The group's bindings in force at `p_at`.
        SELECT b.role, b.member_role, b.include_agents, b.attached_agents
          FROM public.group_role_bindings b
          JOIN public.groups g ON g.id = b.group_id AND g.status = 'active'
         WHERE b.group_id = p_group
           AND b.created_at <= p_at AND (b.revoked_at IS NULL OR p_at < b.revoked_at)
    ), seats AS MATERIALIZED (
        -- Which human holds which bound role at `p_at`: asked once per pair.
        SELECT hs.h AS human, r.role
          FROM holders hs
         CROSS JOIN (SELECT DISTINCT b.role FROM bound b) r
         WHERE public.epigraph_live_role_assignment(hs.h, r.role, p_at) IS NOT NULL
    ), acting AS MATERIALIZED (
        -- The human each candidate answers for: itself, its live link's
        -- operator, or its client allowance's.
        SELECT hs.h AS agent, hs.h AS human, false AS via_agent FROM holders hs
        UNION ALL
        SELECT a.agent, o.operator_id, true
          FROM (SELECT DISTINCT c.agent FROM candidates c) a
         CROSS JOIN LATERAL public.epigraph_operator_actor(a.agent) o
        UNION ALL
        SELECT a.agent, w.h, true
          FROM (SELECT DISTINCT c.agent FROM candidates c) a
         CROSS JOIN LATERAL public.epigraph_allowlisted_operator(a.agent) AS w(h)
         WHERE w.h IS NOT NULL
    ), standing AS MATERIALIZED (
        -- `settled`: a member without looking at the role's attachments.
        SELECT ac.agent, b.role, b.member_role,
               (NOT ac.via_agent OR b.include_agents) AS settled
          FROM acting ac
          JOIN seats s ON s.human = ac.human
          JOIN bound b ON b.role = s.role
         WHERE NOT ac.via_agent OR b.include_agents OR b.attached_agents
    ), live_rows AS MATERIALIZED (
        -- The attachments live at `p_at` as a hop of a copy chain (249: an
        -- instant at or after `now()` is the present). `recorded` is the
        -- further test on a row that is read for its own agent.
        SELECT ra.id, ra.agent_id, ra.role, ra.inherited_from,
               (ra.created_at <= p_at OR p_at >= now()) AS recorded
          FROM public.role_agents ra
         WHERE ra.role IN (SELECT b.role FROM bound b WHERE b.attached_agents)
           AND (ra.detached_at IS NULL OR (p_at < ra.detached_at AND p_at < now()))
           AND ra.valid_from <= p_at
           AND (ra.valid_to IS NULL OR p_at < ra.valid_to)
    ), cut_off (role, agent_id) AS (
        -- 195's sticky detach, walked DOWN once per role: an agent with a
        -- detached row, and every successor below it, except past an agent
        -- that holds a live row made by name (that agent ends the walk).
        SELECT dd.role, dd.agent_id
          FROM public.role_agents dd
         WHERE dd.role IN (SELECT b.role FROM bound b WHERE b.attached_agents)
           AND dd.detached_at IS NOT NULL
           AND (dd.detached_at <= p_at OR p_at >= now())
        UNION
        SELECT k.role, s.child_agent_id
          FROM cut_off k
          JOIN public.agent_succession s ON s.parent_agent_id = k.agent_id
         WHERE (s.attested_at <= p_at OR p_at >= now())
           AND NOT EXISTS (SELECT 1 FROM live_rows dr
                            WHERE dr.agent_id = k.agent_id AND dr.role = k.role
                              AND dr.inherited_from IS NULL AND dr.recorded)
    ), reached (id, agent_id, role, recorded, root_agent, is_copy) AS (
        -- The copy chains, walked DOWN from the rows made by name through
        -- live hops only. A copy of a cut-off agent ends its chain.
        SELECT lr.id, lr.agent_id, lr.role, lr.recorded, lr.agent_id, false
          FROM live_rows lr WHERE lr.inherited_from IS NULL
        UNION ALL
        SELECT lr.id, lr.agent_id, lr.role, lr.recorded, rc.root_agent, true
          FROM reached rc
          JOIN live_rows lr ON lr.inherited_from = rc.id
         WHERE NOT EXISTS (SELECT 1 FROM cut_off k
                            WHERE k.agent_id = lr.agent_id AND k.role = lr.role)
    ), one_context AS MATERIALIZED (
        -- The copy holders that run in exactly one context, and which.
        SELECT s.agent_id, min(s.context_key) AS context_key
          FROM public.agent_prompt_snapshots s
         WHERE s.agent_id IN (SELECT rc.agent_id FROM reached rc WHERE rc.is_copy)
         GROUP BY s.agent_id
        HAVING count(DISTINCT s.context_key) = 1
    ), attached AS MATERIALIZED (
        SELECT rc.agent_id, rc.role FROM reached rc WHERE rc.recorded AND NOT rc.is_copy
        UNION
        SELECT rc.agent_id, rc.role
          FROM reached rc
          JOIN one_context oc ON oc.agent_id = rc.agent_id
          JOIN public.agent_prompt_snapshots rs
            ON rs.agent_id = rc.root_agent AND rs.context_key = oc.context_key
         WHERE rc.recorded AND rc.is_copy
    ), members AS (
        SELECT st.agent, st.member_role FROM standing st WHERE st.settled
        UNION
        SELECT st.agent, st.member_role
          FROM standing st
          JOIN attached att ON att.agent_id = st.agent AND att.role = st.role
         WHERE NOT st.settled
    )
    SELECT DISTINCT c.agent, m.member_role, c.holder
      FROM candidates c
      JOIN members m ON m.agent = c.agent
     ORDER BY 1, 2, 3;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_group_role_roster(uuid, timestamptz) FROM PUBLIC;
