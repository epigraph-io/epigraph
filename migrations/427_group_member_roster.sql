-- 427: `epigraph_group_member_roster(group)`, the LIVE members of ONE group,
-- direct and role-derived, each with its role, answered only to a session
-- whose principal is itself a live member of that group. Backlog a73da110.
--
-- ===================================================================
-- 1. WHY
--
-- No agent-facing surface returned anyone else's membership. `list_my_groups`
-- lists the caller's own groups; `GET /api/v1/groups/:id` returns a count of
-- the explicit rows; the one roster that also lists members derived from a
-- role binding (165's `epigraph_group_role_roster`) is maintenance-only and
-- read by the operator CLI. An agent that routes work between the people of a
-- team could not check who is on it, or at which role, so it reported a
-- role-derived writer as missing.
--
-- This file adds the read behind MCP `list_group_members` and
-- `GET /api/v1/groups/:id/members` (both `groups:read`).
--
-- ===================================================================
-- 2. THE READ
--
--   public.epigraph_group_member_roster(p_group uuid)
--     RETURNS TABLE (agent_id uuid, role text, source text, since timestamptz)
--
-- One row per (member, source, role):
--   * source 'direct': 273's `epigraph_group_live_roster(p_group)` (the
--     unrevoked rows that still count under 164's and 235's lapse rules), with
--     `since` = the row's `joined_at`. Called, not copied: 273 is the one
--     copy of the twin's direct arm (its md5 pin stays the only one).
--   * source 'role-derived': every agent for which 249's
--     `epigraph_role_derived_memberships(agent, now())` answers `p_group`,
--     with the role it answers. `since` = the later of the binding's creation
--     and the start of the holder's live assignment (for an agent, its
--     human's), the earliest such instant when several bindings derive the
--     same role.
-- A member that is both (a direct row and a binding) has one row per source.
-- Rows are ordered by agent, then source, then role.
--
-- A PERSONAL group answers only the caller's own rows (a personal group has
-- no derived members: 165's GRB02 refuses a binding on one).
--
-- ===================================================================
-- 3. THE GATE
--
-- It answers ONLY when one of these holds, and otherwise returns no row:
--   * the session principal (`epigraph_principal_id()`) is a LIVE member of
--     `p_group`, decided by 236's bound `epigraph_live_memberships(principal)`
--     (direct or role-derived, lapsed rows excluded: the read every viewer's
--     group set comes from), AND `p_group` is in the session's stamped group
--     set (`epigraph_session_groups()`), so a request viewer narrowed away
--     from the group does not read its roster either;
--   * the session is a maintenance session (`epigraph_bypass()`);
--   * the session user is a superuser.
-- The gate is uncorrelated (a one-time filter): a refused session scans no
-- binding, no assignment and no membership row, and calls no derivation.
-- A refused call and a call for an id that names no group both return no
-- row, so the function is no existence oracle; the routes check membership
-- first and refuse both alike.
--
-- An agent that only READS its human's team (234's operator arm of the
-- viewer's group set) is not a member and is refused: the stamp holds the
-- group, the bound membership read does not.
--
-- ===================================================================
-- 4. WHAT THIS DISCLOSES, AND TO WHOM
--
-- The direct rows disclose nothing new (273 section 3: row security already
-- shows a stamped member every row of its group).
--
-- The derived rows ARE new to the application role. 165 section 4 kept the
-- derived roster maintenance-only because 165's helpers answer for ANY
-- principal and any group ("an unbound roster read is an oracle", 123). This
-- function is bound: it answers one group, only to a live member of it, the
-- bar 236, 273 and 346 hold every application-callable membership read to.
-- What a member learns is who else is a member of its own group and at which
-- role. It is not told which role, binding or assignment derives a member,
-- but a derived row's `since` (section 2) is the later of the binding's
-- creation and the start of the holder's live assignment, so when a holder
-- was assigned the role after the binding existed, `since` IS that
-- assignment's `valid_from` (and the same instant shows on the holder's
-- derived agents). That is when the holder became a member, the fact a
-- direct row's `joined_at` states too; the binding's creation alone would
-- date the membership before it began.
-- 165's two unbound helpers stay maintenance-only and unchanged.
--
-- The principal setting and the stamp are transports, not authority
-- boundaries (236 section 4): a holder of the application DSN can set both.
-- This removes the AMBIENT answer; it does not stop a hostile DSN holder.
--
-- ===================================================================
-- 5. COST (backlogs 2fd92c55, 8377cf18)
--
-- 165's roster takes EVERY holder of every role bound to the group, ever
-- (no window, no binding-liveness test), then runs one derivation per
-- candidate. This read prunes first, exactly: only bindings of `p_group` that
-- are live now, only holders whose assignment of the bound role is live now
-- (`epigraph_live_role_assignment`, the test the derivation itself applies),
-- and an agent of a holder (live link or client allowance) only when the
-- binding admits agents (`include_agents` or `attached_agents`). Each
-- remaining candidate is then decided by the derivation, so the answer is
-- 249's rule; the pruning only removes candidates it would refuse. A group
-- with no live binding (most groups) costs the gate, 273's read and one
-- empty index scan of `group_role_bindings`.
--
-- If a later migration widens the derivation to a candidate this enumeration
-- does not reach, the roster UNDER-lists that member (fail closed), it never
-- over-lists: every derived row is one the derivation answered.
--
-- `ROWS 20` and `COST 100`: a group's live roster is tens of rows (8377cf18:
-- an inflated set-returning estimate pushes the plan above the JIT
-- thresholds).
--
-- ===================================================================
-- 6. SHAPE
--
-- 172's form: `SET search_path = pg_catalog, pg_temp` (pg_temp last, 271's
-- rule), every public name schema-qualified. Owner `epigraph_maintenance`:
-- its definer frame reads the FORCEd `group_memberships`, `groups`,
-- `group_role_bindings` and `role_assignments` through
-- `epigraph_definer_bypass()`, and may execute 165's, 249's and 123's
-- maintenance-only helpers. Under a NON-member owner the binding and
-- assignment scans read no row and the helpers are refused 42501: fail
-- closed (loud). EXECUTE revoked from PUBLIC, granted to `epigraph_app`. The
-- guarded owner and grant blocks can silently no-op; `tenancy_backfill`'s
-- registers report it.
--
-- ===================================================================
-- 7. DEPLOY ORDER: MIGRATE FIRST
--
-- Additive: no existing body changes, nothing calls the function before the
-- binaries that use it. A binary built with this file calls it from MCP
-- `list_group_members` and `GET /api/v1/groups/:id/members`, which answer
-- 42883 (a 500) without it. Migrate BEFORE deploying the API and MCP
-- binaries (or let `EPIGRAPH_MIGRATE_ON_BOOT` apply it on the first one
-- restarted).
--
-- ===================================================================
-- UNDO: `docs/runbooks/427-undo.sql` (drops the function). Roll the binaries
-- back FIRST.
-- **Applied to throwaway databases only, NOT to any deployed database.**
-- ===================================================================

SET LOCAL lock_timeout = '3s';

CREATE FUNCTION public.epigraph_group_member_roster(p_group uuid)
RETURNS TABLE (agent_id uuid, role text, source text, since timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER
ROWS 20 COST 100
SET search_path = pg_catalog, pg_temp AS $$
    WITH gate AS MATERIALIZED (
        -- Section 3's gate; uncorrelated, evaluated once.
        SELECT (public.epigraph_bypass()
                OR EXISTS (SELECT 1 FROM pg_catalog.pg_roles r
                            WHERE r.rolname = session_user AND r.rolsuper)) AS privileged,
               (public.epigraph_principal_id() IS NOT NULL
                AND p_group = ANY (public.epigraph_session_groups())
                AND EXISTS (SELECT 1
                              FROM public.epigraph_live_memberships(public.epigraph_principal_id()) lm
                             WHERE lm.group_id = p_group)) AS member
    ),
    grp AS MATERIALIZED (
        SELECT g.id, g.kind, gate.privileged
          FROM public.groups g, gate
         WHERE g.id = p_group AND (gate.member OR gate.privileged)
    ),
    direct AS (
        SELECT r.agent_id, r.role, m.joined_at AS since
          FROM grp
         CROSS JOIN LATERAL public.epigraph_group_live_roster(grp.id) r
          JOIN public.group_memberships m
            ON m.group_id = grp.id AND m.agent_id = r.agent_id AND m.revoked_at IS NULL
    ),
    -- Section 5's pruning: live bindings of the group, holders whose
    -- assignment of the bound role is live now.
    holders AS MATERIALIZED (
        SELECT ra.holder_person_id AS holder, b.member_role,
               (b.include_agents OR b.attached_agents) AS admits_agents,
               GREATEST(b.created_at, ra.valid_from) AS since
          FROM grp
          JOIN public.group_role_bindings b
            ON b.group_id = grp.id AND b.revoked_at IS NULL AND b.created_at <= now()
          JOIN public.role_assignments ra
            ON ra.role = b.role AND ra.revoked_at IS NULL
           AND ra.holder_person_id IS NOT NULL
           AND ra.valid_from <= now() AND (ra.valid_to IS NULL OR now() < ra.valid_to)
         WHERE grp.kind <> 'personal'
           AND ra.id = public.epigraph_live_role_assignment(ra.holder_person_id, b.role, now())
    ),
    candidates AS (
        SELECT h.holder AS agent, h.member_role, h.since FROM holders h
        UNION
        SELECT l.agent_id, h.member_role, h.since
          FROM holders h JOIN public.operator_links l ON l.operator_id = h.holder
         WHERE h.admits_agents
        UNION
        SELECT c.agent_id, h.member_role, h.since
          FROM holders h JOIN public.author_binding_clients c ON c.operator_id = h.holder
         WHERE h.admits_agents
    ),
    derived AS (
        -- Each candidate decided by 249's derivation: the answer is its rule.
        SELECT a.agent, d.role,
               (SELECT min(c.since) FROM candidates c
                 WHERE c.agent = a.agent AND c.member_role = d.role) AS since
          FROM (SELECT DISTINCT c.agent FROM candidates c) a
         CROSS JOIN LATERAL public.epigraph_role_derived_memberships(a.agent, now()) d
         WHERE d.group_id = p_group
    )
    SELECT x.agent_id, x.role, x.source, x.since
      FROM (SELECT d.agent_id, d.role, 'direct'::text AS source, d.since FROM direct d
            UNION ALL
            SELECT v.agent, v.role, 'role-derived'::text, v.since FROM derived v) x
     CROSS JOIN grp
     -- Section 2: a personal group answers only the caller's own rows.
     WHERE grp.kind <> 'personal'
        OR grp.privileged
        OR x.agent_id = public.epigraph_principal_id()
     ORDER BY x.agent_id, x.source, x.role
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_group_member_roster(uuid) FROM PUBLIC;

-- Ownership and grants, guarded as every such block since 060. Each
-- ALTER/GRANT names its function literally (tenancy_backfill.rs's static
-- re-own scan reads these statements).
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_group_member_roster(uuid) '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; '
                     'epigraph_group_member_roster stays owned by the migration runner.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_group_member_roster(uuid) '
                'TO epigraph_app';
    END IF;
END $$;
