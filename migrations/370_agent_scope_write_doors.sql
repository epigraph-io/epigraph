-- 370: the declared agent scopes are ENFORCED at the write doors once armed
-- (backlog 30ef13a8 and f363aea6, splits 2/5 and 3/5 of the f8cde19f scope
-- model). Installed DISARMED: with `agent_scope_arming.armed = false` (356's
-- installed state) no write, read or refusal changes.
--
-- ===================================================================
-- 1. WHY
-- ===================================================================
--
-- 356 records, per agent identity, the (group, action class) pairs it is
-- declared to write (`agent_scopes`), and the switch that will enforce them
-- (`agent_scope_arming`, off). No door read either. An agent's write reach is
-- still the union of grants none of which is declared per agent: its own
-- memberships (a writer row admits every class), its operator's grants (107,
-- 206/209, 234), a role binding (165/256). The scope model's rule, ARMED:
-- an AGENT is admitted by a write door for group G and class C only if a
-- LIVE declared row (G, C) exists AND the door's existing check passes. The
-- arm only ever NARROWS what a door admits; it never widens it.
--
-- ===================================================================
-- 2. THE CHECK: `epigraph_require_agent_scope(agent, group, class)`
-- ===================================================================
--
-- SECURITY DEFINER, owned by `epigraph_maintenance`, on `pg_catalog,
-- pg_temp`, EXECUTE for nobody but its owner (the doors below that call it
-- are maintenance-owned definers, or reach it through the principal-bound
-- wrapper in section 3), so no application session can ask it about another
-- agent. In order:
--
--   * DISARMED (`agent_scope_arming.armed` false, or no row): returns. This
--     is the first statement, so a disarmed call reads one row and nothing
--     else;
--   * an unknown class (not one of `claim_write`, `evidence_write`,
--     `edge_write`, `label_write`, `share_publicize`): 22023, a programming
--     error of the caller;
--   * no agent (NULL: an unstamped session) or a PRIVILEGED session
--     (`epigraph_bypass()`, the maintenance role or a superuser: the admin
--     path): returns. The door's other checks decide, as before;
--   * a HUMAN or a ROLE NODE: returns. A human is a REGISTERED human
--     operator (`epigraph_is_human_operator`, `human_operators`, which only
--     maintenance writes) and a role node is one the role catalog names
--     (`platform_roles.role_node_id`). NEVER `agents.agent_type`: 001
--     defaults it to 'human' and `AgentRepository::create` never sets it, so
--     every agent created that way would be exempt (309's header keys
--     human-ness off it for the same reason), and the application role can
--     INSERT an agent of any type. Nor a human `oauth_clients` row (the
--     application role can INSERT one: keyed on it, the exemption fails
--     open). 356's grant guard is restated on the same key (section 3a), so
--     the two agree: whoever is charged here can be given a scope, and
--     whoever cannot be given one is exempt here. Humans keep membership
--     semantics;
--   * under any isolation level but READ COMMITTED: refused AGS01. The
--     declared row is read through the transaction's snapshot, and under
--     REPEATABLE READ or SERIALIZABLE that is the transaction's first, so a
--     scope revoked (and committed) since would still read as live; the
--     level, not the old snapshot, decides (256's and 361's rule). No
--     application write path runs another level;
--   * a live row (agent, group, class): `revoked_at IS NULL`, `valid_from <=`
--     and `valid_to >` the STATEMENT's clock (`clock_timestamp()`, as 165's
--     derived arm), so a transaction opened inside a window does not keep
--     writing past its end: returns;
--   * otherwise: refused AGS01.
--
-- AGS01 is raised with SQLSTATE 42501 and a message that opens `AGS01: ` and
-- names the agent (the caller's own write identity), the class and the
-- group, never an operator. `refusal_codes.rs` registers it (a route-answered
-- 42501 prefix); the REST error mapping answers it 403 with that text and the
-- MCP caller mapping as a coded caller error.
--
-- ===================================================================
-- 3. THE DOORS, EACH WITH ITS CLASS AND ITS GROUP
-- ===================================================================
--
-- claim_write: `epigraph_require_writer_scope(agent, group)`, the claims
-- path's writer scope (122, 165, 166, 256, 361), restated from 361's body
-- with ONE statement added, first: `PERFORM epigraph_require_agent_scope(
-- p_agent, p_group, 'claim_write')`. Its callers (the claims trigger since
-- 185, with 153's lineage rule) pass the writing principal (or the author on
-- a privileged session's write, which section 2 exempts) and the claim's
-- owner group. The claims trigger calls the writer scope only while the
-- OPERATOR BINDING is armed (122's `operator_binding_arming`: its
-- `ELSIF NOT epigraph_operator_binding_armed() THEN RETURN NEW`), so on its
-- own that statement would enforce claim_write only with BOTH switches
-- armed. claim_write is therefore ALSO a row door (below):
-- `claims_agent_scope_claim_door` (AFTER INSERT ON claims) and
-- `claims_agent_scope_reopen_door` (AFTER UPDATE OF is_current, WHEN a
-- retired claim is re-opened: the writer scope checks a re-open as an
-- INSERT), so arming `agent_scope_arming` alone enforces it. With the binding
-- armed too, both ask the same question of the same writer and group (the
-- stamped principal) and the writer scope, a BEFORE trigger's, answers
-- first. One difference, by the row doors' rule below: a claim written
-- inside a maintenance-owned definer frame on an application session (the
-- bug-report intake) is charged by the writer scope (binding armed) but not
-- by the row door (binding disarmed).
--
-- evidence_write, edge_write, label_write (and claim_write's row doors):
-- there is no definer door for these. They are admitted by 077's row
-- security (WITH CHECK
-- `owner_group_id = ANY (epigraph_writable_groups())`, the session's stamped
-- write set), which a maintenance-owned definer frame passes by
-- `epigraph_definer_bypass()`. (The spec named 123's
-- `epigraph_require_operator_scope`; that is the MEMBERSHIP door, a trigger
-- on `group_memberships` that takes no action class, and it is unchanged.)
-- So the arm is placed where that row security decides, as an AFTER ROW
-- trigger running `epigraph_agent_scope_row_door(class)`:
--
--   * `evidence_agent_scope_door`: AFTER INSERT OR UPDATE OR DELETE ON
--     evidence, evidence_write;
--   * `edges_agent_scope_door`: AFTER INSERT OR UPDATE OR DELETE ON edges,
--     edge_write;
--   * `claims_agent_scope_label_door`: AFTER UPDATE OF labels ON claims, WHEN
--     the label set changed, label_write;
--   * `claims_agent_scope_claim_door`: AFTER INSERT ON claims, claim_write;
--   * `claims_agent_scope_reopen_door`: AFTER UPDATE OF is_current ON claims,
--     WHEN a retired claim is made current again, claim_write.
--
-- The group is the row's `owner_group_id` as the INSERT or UPDATE wrote it
-- (after every BEFORE trigger: the declaration, 359's derived default, 114's
-- writer-owned attach, 070/120's edge meet), i.e. the group the row-security
-- check admitted; for a DELETE, the deleted row's (115/120's owner-scoped
-- DELETE policies decide on it). A cascade delete (a claim's or an evidence
-- row's edges, 115's `epigraph_cascade_delete_node_edges`) runs in a
-- maintenance-owned definer frame, so it is not charged. One exception: a row written `('public', world)` (an edge
-- between non-epistemic endpoints, 120's administrative world arm) is
-- admitted for every session and names no group; it is charged to the
-- writing session's own write group (114's `epigraph_writer_group()`, which
-- 120 records as the edge's `writer_group_id`).
--
-- The trigger function is SECURITY INVOKER, so it sees who issues the
-- statement. It checks only a statement issued as the APPLICATION role (a
-- member of `epigraph_app` that is not a superuser), the role 126's
-- restrictive policies are written `TO`: a maintenance-owned definer frame
-- (the tenancy propagation, the share and publicize acts, the bug-report
-- intake) runs its statements as its owner and is its own door, exactly as
-- it passes 077's WITH CHECK by `epigraph_definer_bypass()`; a maintenance
-- or superuser session is the admin path. It then reads the switch (the
-- application role holds SELECT on it, 356) and, armed, calls the
-- principal-bound wrapper `epigraph_require_session_agent_scope(group,
-- class)` (SECURITY DEFINER, maintenance-owned, EXECUTE for the application
-- role), which asks section 2 about `epigraph_principal_id()` and nobody
-- else (236's binding: a request session asks about its own stamp only).
--
-- share_publicize: the two widening acts, restated from 354's bodies with
-- ONE statement each, after classification admitted every claim and before
-- anything is locked further or changed:
--
--   * `epigraph_publicize_claims`: `PERFORM epigraph_require_agent_scope(
--     v_principal, g, 'share_publicize')` for each distinct owner group the
--     act widens (`v_owners`, in group order): the group whose claims become
--     public, where the act already requires a live admin membership;
--   * `epigraph_share_claims_with_team`: the same for `v_home`, the group the
--     shared claims leave (the act already requires its admin, or the
--     author): the group whose private claims a team is let into.
--
-- Both acts already refuse an OPERATED agent outright (242,
-- `refused_not_human`), and an act with any refused claim returns its
-- classification before the new statement; so armed, the new refusal
-- reaches an un-operated agent that the act would otherwise have admitted.
-- A refusal raises (nothing was changed), like the act's VIS04.
--
-- `CREATE OR REPLACE` keeps each restated function's owner
-- (`epigraph_maintenance`), ACL, volatility and pinned search path; the
-- ownership block re-states the owner anyway.
--
-- 3a. 356's grant guard (`epigraph_agent_scopes_guard`, AGS02) is restated
-- from 356's body with its one human test re-keyed the way section 2 keys
-- the exemption: it refuses a scope for a registered human operator or a
-- catalogued role node, and no longer for an `agents` row merely typed
-- 'human' or 'role'. Otherwise an agent created without a type would be
-- charged by the doors and could never be given a row. This is a change to
-- what a MAINTENANCE grant admits, armed or not; it changes no write door.
--
-- ===================================================================
-- 4. DISARMED IS TODAY'S BEHAVIOUR, BYTE FOR BYTE
-- ===================================================================
--
-- Each restated body is its predecessor's text with the one inserted
-- statement (and its comment), nothing else: removing that fragment from
-- the new `prosrc` gives the predecessor's md5 exactly (361's writer scope
-- `11dae73d40e89ed63d540f18c7b1e46d`, 354's publicize
-- `6be48ddb5a73273f97868cac91d1dfc1` and share
-- `442935f9779c1ab905d1e5618384fabc`), which
-- `agent_scope_write_doors.rs::disarmed_the_restated_bodies_are_their_predecessors`
-- measures. The inserted statement returns at its first line while
-- disarmed, and the five row triggers return before calling anything. The
-- same file measures every door's outcome disarmed against the same writes.
-- Byte for byte holds for OUTCOMES, not cost: the row triggers carry no
-- WHEN on the switch, so while disarmed each edge, evidence and claim row
-- still queues an AFTER event and runs a short plpgsql call (two catalog
-- reads). A WHEN needs a function every writing role may EXECUTE (each
-- definer owner included), so it is left for a later change; measure a bulk
-- maintenance edge rewrite before relying on it.
-- The one change disarmed is section 3a's: a maintenance grant to an
-- agent typed 'human' or 'role' that is not a registered human or a
-- catalogued role node is admitted where 356 refused it AGS02.
--
-- ===================================================================
-- 5. ARMING (an operator step; NOT done here)
-- ===================================================================
--
-- Arming is a superuser statement until the audited verb lands (with the
-- operator CLI, backlog 4331effc):
--
--   UPDATE public.agent_scope_arming
--      SET armed = true, changed_at = now(), changed_by = session_user,
--          reason = '<why, and the measurement it rests on>';
--
-- and `armed = false` disarms it (reversible: disarmed is today's behaviour).
-- Before arming, every agent identity that writes must hold its declared
-- rows, or its writes are refused AGS01:
--
--   * every evidence write also writes the evidence's stored edge to its
--     claim on the same session (backlog 2d60f619), so evidence_write needs
--     edge_write in the same group;
--   * a supersede act writes its act edge, and an ingest writes AUTHORED
--     edges (`('public', world)`, charged to the writer's group), so those
--     need edge_write too;
--   * system and service agents (an ingester, an intake's filer) are agents:
--     they need rows like any other;
--   * claim_write is enforced with this switch alone (section 3's claim
--     row doors), whether or not the operator binding is armed;
--   * every agent identity that writes and is NOT a registered human
--     operator or a catalogued role node is charged, whatever its
--     `agent_type` (section 2): count first the writing agents with no
--     `human_operators` row whose `agent_type` is 'human' or 'role', or that
--     hold a human `oauth_clients` row. Each is newly charged (before 370 the
--     356 guard would not even grant it a scope); a person among them is
--     registered as a human operator, every other one is granted its rows.
--
-- Record today's effective grants as declared rows first (backlog 4331effc's
-- `seed --from-memberships`), measure the refusals on a staging copy, then arm.
--
-- NOT COVERED by this file (named, for a later change): a claim UPDATE of
-- other columns than the lineage the claims trigger checks, and a claim
-- DELETE (outside the writer scope, as for 122's OPL02); the `group_admin`
-- class (no door reads it); the audited arm/disarm verb; and narrowing 169's
-- own-row audit arm for 356's `platform.agent_scope_*` events.
--
-- ===================================================================
-- 6. PRECONDITION, DEPLOY ORDER AND UNDO
-- ===================================================================
--
-- PRECONDITION: the four bodies in place must be the ones this file
-- restates (md5 of `prosrc` above); over any other body this file raises
-- 55000 and changes nothing, so it never silently discards another
-- migration's restatement.
--
-- No binary depends on it; apply it whenever (disarmed it changes nothing).
-- A binary that answers AGS01 as 403 is only needed before ARMING.
--
-- UNDO: `docs/runbooks/370-undo.sql` drops the five triggers and the three
-- new functions and restates 361's writer scope, 354's two acts and 356's
-- grant guard byte for byte; run it BEFORE `361-undo.sql`, `356-undo.sql` and `354-undo.sql`.
-- **Applied to throwaway databases only, NOT to any deployed database.**
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_ws text;
    v_pub text;
    v_share text;
    v_guard text;
BEGIN
    SELECT pg_catalog.md5(p.prosrc) INTO v_ws FROM pg_catalog.pg_proc p
     WHERE p.oid = pg_catalog.to_regprocedure('public.epigraph_require_writer_scope(uuid, uuid)');
    SELECT pg_catalog.md5(p.prosrc) INTO v_pub FROM pg_catalog.pg_proc p
     WHERE p.oid = pg_catalog.to_regprocedure('public.epigraph_publicize_claims(uuid[], text)');
    SELECT pg_catalog.md5(p.prosrc) INTO v_share FROM pg_catalog.pg_proc p
     WHERE p.oid = pg_catalog.to_regprocedure(
               'public.epigraph_share_claims_with_team(uuid[], uuid, text)');
    SELECT pg_catalog.md5(p.prosrc) INTO v_guard FROM pg_catalog.pg_proc p
     WHERE p.oid = pg_catalog.to_regprocedure('public.epigraph_agent_scopes_guard()');
    IF (v_ws, v_pub, v_share, v_guard) IS DISTINCT FROM
       ('11dae73d40e89ed63d540f18c7b1e46d', '6be48ddb5a73273f97868cac91d1dfc1',
        '442935f9779c1ab905d1e5618384fabc', '9834cc47a014c44e17e3f8acd4903ee4') THEN
        RAISE EXCEPTION '370: epigraph_require_writer_scope (prosrc md5 %), '
                        'epigraph_publicize_claims (%), epigraph_share_claims_with_team (%) '
                        'or epigraph_agent_scopes_guard (%) is not the body 370 re-states '
                        '(361''s, 354''s, 354''s, 356''s). Another migration re-bodied it; '
                        'nothing was changed',
                        COALESCE(v_ws, '(absent)'), COALESCE(v_pub, '(absent)'),
                        COALESCE(v_share, '(absent)'), COALESCE(v_guard, '(absent)')
            USING ERRCODE = '55000',
                  HINT = 'Re-state the MERGED body in a later migration instead.';
    END IF;
END $$;

-- ===================================================================
-- THE CHECK (section 2)
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_require_agent_scope(
    p_agent uuid, p_group uuid, p_class text)
RETURNS void
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT COALESCE((SELECT a.armed FROM public.agent_scope_arming a WHERE a.singleton),
                    false) THEN
        RETURN;
    END IF;
    IF p_class IS NULL OR p_class NOT IN ('claim_write', 'evidence_write', 'edge_write',
                                          'label_write', 'share_publicize') THEN
        RAISE EXCEPTION 'epigraph_require_agent_scope: % is not a write door''s class',
                        COALESCE(p_class, '(null)')
            USING ERRCODE = '22023';
    END IF;
    IF p_agent IS NULL OR public.epigraph_bypass() THEN
        RETURN;
    END IF;
    -- A human is a REGISTERED operator, and a role node is a catalogued one;
    -- never `agents.agent_type`, which 001 defaults to 'human' for every row
    -- (309's rule): keyed on it, every agent created without a type would
    -- be exempt.
    IF public.epigraph_is_human_operator(p_agent)
       OR EXISTS (SELECT 1 FROM public.platform_roles r WHERE r.role_node_id = p_agent) THEN
        RETURN;
    END IF;
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'AGS01: agent % writes % in group % under %, and a declared scope '
                        'admits a write only under READ COMMITTED: an older snapshot would '
                        'still see a scope revoked since; nothing was written',
                        p_agent, p_class, p_group, current_setting('transaction_isolation')
            USING ERRCODE = '42501',
                  HINT = 'Write under READ COMMITTED (the default).';
    END IF;
    IF p_group IS NOT NULL
       AND EXISTS (SELECT 1 FROM public.agent_scopes s
                    WHERE s.agent_id = p_agent AND s.group_id = p_group
                      AND s.action_class = p_class AND s.revoked_at IS NULL
                      AND s.valid_from <= clock_timestamp()
                      AND (s.valid_to IS NULL OR clock_timestamp() < s.valid_to)) THEN
        RETURN;
    END IF;
    RAISE EXCEPTION 'AGS01: agent % holds no live declared % scope in group %; an agent '
                    'writes only where its declared scopes admit it; nothing was written',
                    p_agent, p_class, COALESCE(p_group::text, '(none)')
        USING ERRCODE = '42501',
              HINT = 'A maintenance session declares a scope with epigraph_agent_scope_grant.';
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_require_agent_scope(uuid, uuid, text) FROM PUBLIC;

-- The principal-bound wrapper the row doors call (section 3).
CREATE OR REPLACE FUNCTION public.epigraph_require_session_agent_scope(
    p_group uuid, p_class text)
RETURNS void
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_group uuid := p_group;
BEGIN
    -- A `('public', world)` row names no group (120's administrative arm):
    -- charged to the writing session's own write group.
    IF v_group = '00000000-0000-0000-0000-000000000000'::uuid THEN
        v_group := public.epigraph_writer_group();
    END IF;
    PERFORM public.epigraph_require_agent_scope(public.epigraph_principal_id(), v_group,
                                                p_class);
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_require_session_agent_scope(uuid, text) FROM PUBLIC;

-- ===================================================================
-- 356's grant guard, on the check's human key (section 3a)
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_agent_scopes_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_OP = 'DELETE' OR TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'AGS02: agent_scopes rows are append-only (migration 356); % refused. '
                        'End a scope with epigraph_agent_scope_revoke', TG_OP
            USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.revoked_at IS NOT NULL OR NEW.revoked_by IS NOT NULL
           OR NEW.revoke_reason IS NOT NULL THEN
            RAISE EXCEPTION 'AGS02: a scope is recorded live; end it with '
                            'epigraph_agent_scope_revoke'
                USING ERRCODE = '55000';
        END IF;
        IF NEW.granted_by IS DISTINCT FROM session_user::text
           OR NEW.created_at IS DISTINCT FROM now() THEN
            RAISE EXCEPTION 'AGS02: granted_by and created_at are recorded by the database (the '
                            'writing login, now()); a grant does not supply them'
                USING ERRCODE = '55000';
        END IF;
        IF NEW.valid_from < now() - interval '1 minute' THEN
            RAISE EXCEPTION 'AGS02: a scope is never back-dated (valid_from % is before now)',
                            NEW.valid_from
                USING ERRCODE = '55000';
        END IF;
        -- 370: a human is a registered operator, a role node a catalogued
        -- one, never `agent_type` (001 defaults it to 'human'), the key 370's
        -- check exempts on.
        IF public.epigraph_is_human_operator(NEW.agent_id)
           OR EXISTS (SELECT 1 FROM public.platform_roles r
                       WHERE r.role_node_id = NEW.agent_id) THEN
            RAISE EXCEPTION 'AGS02: % is a human or a role node; only an agent identity is '
                            'given declared scopes', NEW.agent_id
                USING ERRCODE = '55000';
        END IF;
        IF NEW.role_attachment_id IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM public.role_agents r
                            WHERE r.id = NEW.role_attachment_id
                              AND r.agent_id = NEW.agent_id
                              AND r.detached_at IS NULL) THEN
            RAISE EXCEPTION 'AGS02: role attachment % is not a live attachment of agent %',
                            NEW.role_attachment_id, NEW.agent_id
                USING ERRCODE = '55000';
        END IF;
        RETURN NEW;
    END IF;
    -- UPDATE: the one revoke, nothing else; a revoked row is final.
    IF OLD.revoked_at IS NOT NULL THEN
        RAISE EXCEPTION 'AGS02: scope % is revoked, and a revoke is final', OLD.id
            USING ERRCODE = '55000';
    END IF;
    IF NEW.revoked_at IS NULL OR NEW.revoked_at <> now()
       OR NEW.revoked_by IS DISTINCT FROM session_user::text
       OR NEW.revoke_reason IS NULL OR length(btrim(NEW.revoke_reason)) = 0
       OR (NEW.id, NEW.agent_id, NEW.group_id, NEW.action_class, NEW.valid_from, NEW.valid_to,
           NEW.granted_by, NEW.reason, NEW.role_attachment_id, NEW.created_at)
          IS DISTINCT FROM
          (OLD.id, OLD.agent_id, OLD.group_id, OLD.action_class, OLD.valid_from, OLD.valid_to,
           OLD.granted_by, OLD.reason, OLD.role_attachment_id, OLD.created_at) THEN
        RAISE EXCEPTION 'AGS02: a scope is only ever revoked (revoked_at = now(), revoked_by = '
                        'the revoking login, and a revoke_reason), nothing else; nothing was '
                        'changed'
            USING ERRCODE = '55000',
                  HINT = 'Revoke it with epigraph_agent_scope_revoke and grant a new one.';
    END IF;
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_agent_scopes_guard() FROM PUBLIC;

-- The row doors' trigger body (section 3). INVOKER on purpose: it must see
-- the role the statement runs as.
CREATE OR REPLACE FUNCTION public.epigraph_agent_scope_row_door()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname = 'epigraph_app') THEN
        RETURN NULL;
    END IF;
    -- Only a statement issued as the application role: a maintenance-owned
    -- definer frame runs as its owner, and a superuser or maintenance session
    -- is the admin path.
    IF NOT pg_catalog.pg_has_role(current_user, 'epigraph_app', 'USAGE')
       OR EXISTS (SELECT 1 FROM pg_catalog.pg_roles r
                   WHERE r.rolname = current_user AND r.rolsuper) THEN
        RETURN NULL;
    END IF;
    IF NOT COALESCE((SELECT a.armed FROM public.agent_scope_arming a WHERE a.singleton),
                    false) THEN
        RETURN NULL;
    END IF;
    IF TG_OP = 'DELETE' THEN
        PERFORM public.epigraph_require_session_agent_scope(OLD.owner_group_id, TG_ARGV[0]);
    ELSE
        PERFORM public.epigraph_require_session_agent_scope(NEW.owner_group_id, TG_ARGV[0]);
    END IF;
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_agent_scope_row_door() FROM PUBLIC;

-- ===================================================================
-- claim_write: 361's writer scope, with the one statement (section 3)
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_require_writer_scope(p_agent uuid, p_group uuid)
RETURNS void
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = public, pg_temp AS $$
DECLARE
    v_human   uuid;
    v_direct  boolean;
    v_derived boolean;
BEGIN
    -- 370: once armed, an agent writes a claim into a group only under a
    -- live declared claim_write scope there (a no-op disarmed).
    PERFORM public.epigraph_require_agent_scope(p_agent, p_group, 'claim_write');
    IF NOT public.epigraph_operator_binding_armed() THEN
        RETURN;
    END IF;
    -- 166: ROL01, the agent the claims trigger checks here (the author, or
    -- the stamped writer when that is someone else).
    PERFORM public.epigraph_require_role_holder(p_agent);
    v_human := public.epigraph_human_of(p_agent, false);
    IF v_human IS NULL THEN
        RETURN;
    END IF;
    -- 122's direct arm; 361: it admits only under READ COMMITTED. Under
    -- REPEATABLE READ or SERIALIZABLE it reads the transaction's first
    -- snapshot, so a membership revoked or demoted (and committed) since
    -- would still read as a live writer row; the level, not the old
    -- snapshot, decides (256's rule for the derived arm).
    v_direct := public.epigraph_operator_writes_group(v_human, p_group);
    IF v_direct AND current_setting('transaction_isolation') = 'read committed' THEN
        RETURN;
    END IF;
    -- 165: the principal's own derived membership, by the viewer's rule, at
    -- this statement's clock (a transaction opened in the window does not
    -- keep writing past its end). Not evaluated when the direct arm already
    -- decided (361: that write is refused below either way).
    v_derived := NOT v_direct
                 AND EXISTS (SELECT 1
                               FROM public.epigraph_role_derived_memberships(p_agent, clock_timestamp()) d
                              WHERE d.group_id = p_group AND d.role = 'writer');
    -- 256: and only under READ COMMITTED. Under REPEATABLE READ or
    -- SERIALIZABLE the derivation reads the transaction's first snapshot, so
    -- an assignment or binding ended (and committed) since would still read
    -- as live; the level, not the old snapshot, decides (166's ROL01 rule).
    IF v_derived AND current_setting('transaction_isolation') = 'read committed' THEN
        RETURN;
    END IF;
    IF public.epigraph_operator_scope_exempt() THEN
        RETURN;
    END IF;
    IF v_direct THEN
        RAISE EXCEPTION 'OPL02: principal % reaches group % through a direct membership of '
                        'operator %, and a write through a direct membership is admitted only '
                        'under READ COMMITTED (this transaction is %): an older snapshot would '
                        'still see a membership revoked since', p_agent, p_group, v_human,
                        current_setting('transaction_isolation')
            USING ERRCODE = 'OPL02',
                  HINT = 'Nothing was written. Write under READ COMMITTED (the default).';
    END IF;
    IF v_derived THEN
        RAISE EXCEPTION 'OPL02: principal % reaches group % only through a role binding, and a '
                        'write through a role binding is admitted only under READ COMMITTED '
                        '(this transaction is %): an older snapshot would still see an '
                        'assignment or binding ended since', p_agent, p_group,
                        current_setting('transaction_isolation')
            USING ERRCODE = 'OPL02',
                  HINT = 'Nothing was written. Write under READ COMMITTED (the default).';
    END IF;
    IF v_human = p_agent THEN
        RAISE EXCEPTION 'OPL02: human operator % holds no writer/admin membership in group %; '
                        'a human writes only where it writes', p_agent, p_group
            USING ERRCODE = 'OPL02',
                  HINT = 'Write into a group you write (your personal group is the default). '
                         'A custodial revision is made on the maintenance DSN with '
                         'epigraph-operator custodial-supersede.';
    END IF;
    RAISE EXCEPTION 'OPL02: agent % is linked to operator %, which holds no writer/admin '
                    'membership in group %; a linked agent writes only where its own operator '
                    'writes', p_agent, v_human, p_group
        USING ERRCODE = 'OPL02',
              HINT = 'Write into a group the operator writes (its personal group is the '
                     'default), or have the operator join the group first. No application '
                     'session crosses humans, a custodian''s included.';
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_require_writer_scope(uuid, uuid) FROM PUBLIC;

-- ===================================================================
-- share_publicize: 354's publicize, with the one statement (section 3)
-- ===================================================================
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

-- ===================================================================
-- share_publicize: 354's share, with the one statement (section 3)
-- ===================================================================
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
-- evidence_write, edge_write, label_write: the row doors (section 3)
-- ===================================================================
DROP TRIGGER IF EXISTS evidence_agent_scope_door ON public.evidence;
CREATE TRIGGER evidence_agent_scope_door
    AFTER INSERT OR UPDATE OR DELETE ON public.evidence
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_agent_scope_row_door('evidence_write');

DROP TRIGGER IF EXISTS edges_agent_scope_door ON public.edges;
CREATE TRIGGER edges_agent_scope_door
    AFTER INSERT OR UPDATE OR DELETE ON public.edges
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_agent_scope_row_door('edge_write');

DROP TRIGGER IF EXISTS claims_agent_scope_label_door ON public.claims;
CREATE TRIGGER claims_agent_scope_label_door
    AFTER UPDATE OF labels ON public.claims
    FOR EACH ROW WHEN (OLD.labels IS DISTINCT FROM NEW.labels)
    EXECUTE FUNCTION public.epigraph_agent_scope_row_door('label_write');

-- claim_write's row doors (section 3): the writer scope's statement is only
-- reached while the operator binding is armed; these enforce claim_write on
-- the scope switch alone. A re-open is checked as an INSERT, as the claims
-- trigger checks it.
DROP TRIGGER IF EXISTS claims_agent_scope_claim_door ON public.claims;
CREATE TRIGGER claims_agent_scope_claim_door
    AFTER INSERT ON public.claims
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_agent_scope_row_door('claim_write');

DROP TRIGGER IF EXISTS claims_agent_scope_reopen_door ON public.claims;
CREATE TRIGGER claims_agent_scope_reopen_door
    AFTER UPDATE OF is_current ON public.claims
    FOR EACH ROW WHEN (NOT COALESCE(OLD.is_current, true) AND COALESCE(NEW.is_current, true))
    EXECUTE FUNCTION public.epigraph_agent_scope_row_door('claim_write');

-- ===================================================================
-- OWNERSHIP AND GRANTS, guarded as every such block since 060 is. The
-- check is EXECUTE for its owner only (the maintenance-owned doors call it);
-- the principal-bound wrapper is EXECUTE for the application role (the row
-- doors call it on the role's statements). The restated bodies keep their
-- owner and ACL (CREATE OR REPLACE); their owner is re-stated.
-- ===================================================================
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_require_agent_scope(uuid, uuid, text) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_require_session_agent_scope(uuid, text) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_require_writer_scope(uuid, uuid) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_publicize_claims(uuid[], text) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_share_claims_with_team(uuid[], uuid, text) '
                'OWNER TO epigraph_maintenance';
        -- The check reads these as its owner.
        EXECUTE 'GRANT SELECT ON public.agent_scopes TO epigraph_maintenance';
        EXECUTE 'GRANT SELECT ON public.agent_scope_arming TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 370 agent scope '
                     'check is owned by the migrating role.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'REVOKE EXECUTE ON FUNCTION public.epigraph_require_agent_scope(uuid, uuid, '
                'text) FROM epigraph_app';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_require_session_agent_scope(uuid, '
                'text) TO epigraph_app';
        EXECUTE 'REVOKE EXECUTE ON FUNCTION public.epigraph_agent_scope_row_door() '
                'FROM epigraph_app';
    END IF;
END $$;
