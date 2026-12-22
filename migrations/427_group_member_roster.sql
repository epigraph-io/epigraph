-- 427: `epigraph_group_member_roster(group)`, the LIVE members of ONE group,
-- direct and role-derived, each with its role, answered only to a session
-- whose principal is itself a live member of that group, or an agent acting
-- (107's acting link) for a person who is a live direct member of it
-- (`epigraph_reads_group_roster(group)` decides). Backlogs a73da110, d90b0956.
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
--     same role. A binding that admits only ATTACHED agents (179) counts
--     toward that minimum for every agent of its holder, so an agent admitted
--     by another binding at the same role can be dated by the earlier one; who
--     is listed, and at which role, is unaffected.
-- A member that is both (a direct row and a binding) has one row per source.
-- Rows are ordered by agent, then source, then role.
--
-- A PERSONAL group answers only the caller's own rows (a personal group has
-- no derived members: 165's GRB02 refuses a binding on one).
--
-- ===================================================================
-- 3. THE GATE
--
--   public.epigraph_reads_group_roster(p_group uuid) RETURNS boolean
--
-- is the one decision; the roster and the binaries' membership check
-- (`GroupMembershipRepository::list_members_for_caller_conn`) both call it. It
-- takes no agent argument (077's reasoning: a two-argument form is a
-- membership oracle) and reads no login fact, so it answers alike on every
-- role. It is true when `p_group` is in the session's stamped group set
-- (`epigraph_session_groups()`, so a request viewer narrowed away from the
-- group does not read its roster) AND one of these holds for the session
-- principal (`epigraph_principal_id()`):
--   * MEMBER: it is a LIVE member of `p_group`, decided by 236's bound
--     `epigraph_live_memberships(principal)` (direct or role-derived, lapsed
--     rows excluded: the read every viewer's group set comes from);
--   * ACTING FOR A MEMBER: 107's `epigraph_operator_actor(principal)` answers
--     (its ACTING link: a not-retired `operator_links` row, AND the agent's
--     live writer or admin row in its person's personal group, AND the
--     person's own live row there), AND 234's
--     `epigraph_readable_teams(principal)` answers `p_group` through its
--     'operator' arm: an active team or community the linked person, a live
--     human operator, holds an unrevoked DIRECT row of.
--
-- Both derivations are called and not copied. An acting agent loses the roster
-- when the link retires, when its row (or its person's) in the person's
-- personal group is revoked (107's ordinary way to end an agent's authority),
-- when the person leaves the group, or when the person's registration is
-- revoked. This is narrower than 234's own read rule, which asks only that the
-- link is not retired: an agent whose acting row was revoked still reads the
-- team's rows through 234 but not its roster. The stamp is never the proof:
-- any holder of the application DSN can set it. The arm does NOT admit:
--   * an agent bound to a person by a client allowance only (149): 234 reads
--     such an agent's teams through the same helper, so the acting link is
--     asked for by name;
--   * an agent of a holder whose membership is role-derived: whether a role
--     reaches the holder's agents is the binding's own rule (179), and an
--     agent the binding admits is a MEMBER above;
--   * a PERSONAL group: 234 answers teams and communities only. A linked agent
--     normally holds its own writer row in its person's personal group; it is
--     then a member there and, as section 2 says, reads only its own row.
--
-- The roster answers a STAMPED session by that decision alone, whatever its
-- login. An UNSTAMPED session (no principal) reads it only when it is a
-- maintenance session (`epigraph_bypass()`) or the session user is a
-- superuser.
-- The gate is uncorrelated (a one-time filter): a refused session scans no
-- binding, no assignment and no membership row of the group, and derives no
-- candidate. A refused call and a call for an id that names no group both
-- return no row, so the function is no existence oracle; the routes check the
-- decision first and refuse both alike.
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
-- function is bound: it answers one group, only to a live member of it or an
-- agent acting (section 3) for a live direct member of it. The second audience is
-- wider than 236's, 273's and 346's, and is the operator's decision (ruling
-- 8d00cdba): the agent already reads the team's rows (234), and now also reads
-- who is on it. It reads the same rows its person reads, not more.
-- What a caller learns is who is a member of that one group and at which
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
-- The gate decides MEMBER first; the acting arm runs only when that fails, and
-- asks first for the caller's OWN acting link (`operator_links` by its primary
-- key), as a CASE arm of its own so the order is fixed: an unlinked caller
-- calls no team derivation and no caller walks the link table.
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
-- Both functions, in 172's form: `SET search_path = pg_catalog, pg_temp` (pg_temp last, 271's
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
-- Additive: no existing body changes, nothing calls either function before the
-- binaries that use them. A binary built with this file calls both from MCP
-- `list_group_members` and `GET /api/v1/groups/:id/members`, which answer
-- 42883 (a 500) without them. Migrate BEFORE deploying the API and MCP
-- binaries (or let `EPIGRAPH_MIGRATE_ON_BOOT` apply it on the first one
-- restarted).
--
-- ===================================================================
-- UNDO: `docs/runbooks/427-undo.sql` (drops both functions). Roll the binaries
-- back FIRST.
-- **Applied to throwaway databases only, NOT to any deployed database.**
-- ===================================================================

SET LOCAL lock_timeout = '3s';

-- Section 3's decision.
CREATE FUNCTION public.epigraph_reads_group_roster(p_group uuid)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT CASE
        WHEN public.epigraph_principal_id() IS NULL
          OR NOT COALESCE(p_group = ANY (public.epigraph_session_groups()), false)
            THEN false
        WHEN EXISTS (SELECT 1
                       FROM public.epigraph_live_memberships(public.epigraph_principal_id()) lm
                      WHERE lm.group_id = p_group)
            THEN true
        WHEN NOT EXISTS (SELECT 1
                           FROM public.epigraph_operator_actor(public.epigraph_principal_id()))
            THEN false
        ELSE EXISTS (SELECT 1
                       FROM public.epigraph_readable_teams(public.epigraph_principal_id()) t
                      WHERE t.group_id = p_group
                        AND t.via = 'operator')
    END
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_reads_group_roster(uuid) FROM PUBLIC;

CREATE FUNCTION public.epigraph_group_member_roster(p_group uuid)
RETURNS TABLE (agent_id uuid, role text, source text, since timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER
ROWS 20 COST 100
SET search_path = pg_catalog, pg_temp AS $$
    WITH gate AS MATERIALIZED (
        -- Section 3's gate; uncorrelated, evaluated once.
        SELECT (public.epigraph_principal_id() IS NULL
                AND (public.epigraph_bypass()
                     OR EXISTS (SELECT 1 FROM pg_catalog.pg_roles r
                                 WHERE r.rolname = session_user AND r.rolsuper))) AS privileged,
               public.epigraph_reads_group_roster(p_group) AS admitted
    ),
    grp AS MATERIALIZED (
        SELECT g.id, g.kind, gate.privileged
          FROM public.groups g, gate
         WHERE g.id = p_group AND (gate.admitted OR gate.privileged)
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
        EXECUTE 'ALTER FUNCTION public.epigraph_reads_group_roster(uuid) '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 427 functions '
                     'stay owned by the migration runner.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_group_member_roster(uuid) '
                'TO epigraph_app';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_reads_group_roster(uuid) '
                'TO epigraph_app';
    END IF;
END $$;
