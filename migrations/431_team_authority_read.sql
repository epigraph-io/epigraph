-- 431: the team-scoped authority read, `epigraph_team_authority(group,
-- agent)`, answered only to a registered service reader or to a live admin
-- of the group, and its maintenance-only reader registry
-- `team_authority_readers`. Ownership program P1b (backlog 2e2c3ec3).
--
-- ===================================================================
-- 1. WHY
--
-- A scheduler that follows a workflow lineage's head checks, for every item
-- of a new generation, that the item's writer is a live member of the
-- workflow's owning team (the "teams own, writers get credit" rule). It asks
-- one question per writer: is agent X a live writer or admin of group G, and
-- who is X's live operator? Nothing answers it to a caller that is not X:
-- 236 bound `epigraph_live_memberships` to the session principal, 346 bound
-- the team lists the same way, and 273's roster lists only explicit rows to
-- a session whose stamp already holds G. So the check fails closed for every
-- writer the scheduler cannot vouch for itself.
--
-- This file adds that ONE answer, to two callers only:
--   (a) the agent of a service OAuth client on the maintenance-only registry
--       `team_authority_readers` (the scheduler's resolver client), and
--   (b) a live admin of G, resolved for the session principal
--       (`epigraph_is_group_admin`, 346's body).
-- Anyone else is refused, an instance custodian included: a token's
-- `claims:admin` is not a database principal and admits nothing here.
--
-- The resolver cannot be a registered system agent instead: 352's
-- registration guard refuses any agent that is the principal of a
-- non-revoked OAuth client, and the resolver authenticates as one. The
-- registry copies 149's `author_binding_clients` shape instead: one row per
-- client, pinned to that client's agent, revocable, audited, with its rules
-- on the table.
--
-- ===================================================================
-- 2. THE READ
--
--   public.epigraph_team_authority(p_group uuid, p_agent uuid)
--     RETURNS TABLE (role text, live_operator uuid)
--
-- Exactly ONE row per call, one (group, agent) pair: there is no listing.
--   * Admitted: `role` is `p_agent`'s highest live role in `p_group`
--     (`admin` > `writer` > `reader`), read from 236's
--     `epigraph_live_memberships_unbound` (direct rows under 164's and 235's
--     lapse rules, plus 165/249 role-derived memberships), or `none` when it
--     holds none (a non-member, an unknown id, a revoked row). `live_operator`
--     is `epigraph_human_of(p_agent, true)` (the agent's LIVE operator link,
--     else its unrevoked 149 allowance, every status re-checked), NULL when
--     that is the agent itself (a registered human has no operator), and NULL
--     for a non-member whatever its binding: the read is not an operator
--     oracle for agents outside the group.
--   * Refused: `('refused', NULL)`. The refusal is RETURNED, never raised,
--     so its audit row commits (125's rule: a refusal that must be audited
--     does not raise; the application role cannot write the row itself).
--     The caller maps it to its own refusal (the API answers 403).
--
-- Reader arm (a), re-checked at every call (149's read-time shape, so a
-- suspended client, a second live client, a later link or registration ends
-- the answer without touching the registry row): the session principal is the
-- agent of a live registry row whose client is still `active`, still a
-- `service` client, still pinned to that agent, and that agent's only
-- non-revoked client; the agent is not a registered human operator, holds no
-- `operator_links` row as agent or operator, and is not a system agent.
--
-- The principal setting is a transport, not an authority boundary (236
-- section 4): a holder of the application DSN can stamp any principal. This
-- removes the ambient answer; it does not stop a hostile DSN holder.
--
-- ===================================================================
-- 3. THE AUDIT
--
-- Every call writes ONE `security_events` row, `team_authority.read`:
-- `agent_id` is the CALLER (the session principal, NULL when unstamped),
-- never the subject, so 129's read policy shows the row to the caller only;
-- `success` is whether the call was admitted; `details` names the asked
-- `group_id` and `agent_id`, the arm that admitted it and, when admitted, the
-- answered role. A new RESTRICTIVE INSERT policy reserves the
-- `team_authority.` prefix (trimmed, case-folded) to a privileged session or
-- a maintenance-owned definer frame, at `created_at = now()` (255's shape),
-- so no application session can forge or back-date one.
--
-- ===================================================================
-- 4. THE REGISTRY
--
-- Written only by a maintenance session, through two definers
-- (`epigraph_register_team_authority_reader`,
-- `epigraph_revoke_team_authority_reader`) that only the maintenance role may
-- EXECUTE. The rules live on the TABLE (149 section 2): guard triggers refuse
-- a non-privileged session, an ineligible client (not `service`, not active,
-- no agent yet, an agent that is a human operator, linked, operating, a
-- system agent, or holding a second non-revoked client), a missing reason,
-- any change but the one revoke, any change to a revoked row and any DELETE.
-- An AFTER trigger writes one `platform.` row per registration and per
-- revoke. The application role holds no privilege on the table. No row is
-- seeded: a reader is registered on a maintenance DSN after deploy
-- (`epigraph-operator register-team-authority-reader`).
--
-- No reverse guard on `operator_links`, `system_agents` or `oauth_clients`:
-- the read re-checks every condition, so a later link or registration only
-- ends the reader's answer (fail closed).
--
-- ===================================================================
-- 5. DEPLOY AND UNDO
--
-- Applying this file changes no existing behaviour: two new definers, a new
-- read, a new table and a new INSERT policy on a prefix nothing writes yet.
-- Deploy order: migrate, then the binary (its route calls the read).
-- Undo: `docs/runbooks/431-undo.sql` (roll the binary back first).

SET LOCAL lock_timeout = '3s';

CREATE TABLE public.team_authority_readers (
    client_id      uuid PRIMARY KEY REFERENCES public.oauth_clients(id) ON DELETE RESTRICT,
    agent_id       uuid NOT NULL REFERENCES public.agents(id) ON DELETE RESTRICT,
    reason         text NOT NULL,
    added_at       timestamptz NOT NULL DEFAULT now(),
    added_by       text NOT NULL DEFAULT session_user,
    revoked_at     timestamptz,
    revoked_by     text,
    revoked_reason text,
    CONSTRAINT team_authority_readers_revoke_whole CHECK (
        (revoked_at IS NULL) = (revoked_by IS NULL)
        AND (revoked_at IS NULL) = (revoked_reason IS NULL))
);
-- One live registration per agent.
CREATE UNIQUE INDEX team_authority_readers_one_live_per_agent
    ON public.team_authority_readers (agent_id) WHERE revoked_at IS NULL;
REVOKE ALL ON public.team_authority_readers FROM PUBLIC;

-- -------------------------------------------------------------------
-- BEFORE INSERT: a privileged session; a live row; a reason; provenance
-- stamped here; an ACTIVE service client that already has its agent (pinned
-- here) and is that agent's only non-revoked client; an agent that is not a
-- human operator, not linked, operates no agent and is not a system agent;
-- no other live registration for the agent. Serialised with every link write
-- by 107 section 10's advisory lock.
-- -------------------------------------------------------------------
CREATE FUNCTION public.epigraph_team_authority_readers_guard_insert()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_agent  uuid;
    v_type   text;
    v_status text;
BEGIN
    IF NOT public.epigraph_bypass() THEN
        RAISE EXCEPTION 'team_authority_readers: only a maintenance session registers a reader'
            USING ERRCODE = '42501';
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext('epigraph.operator_links'));
    IF NEW.revoked_at IS NOT NULL OR NEW.revoked_by IS NOT NULL
       OR NEW.revoked_reason IS NOT NULL THEN
        RAISE EXCEPTION 'team_authority_readers: a reader is registered live; revoke it with '
                        'epigraph_revoke_team_authority_reader' USING ERRCODE = '55000';
    END IF;
    IF NEW.reason IS NULL OR pg_catalog.length(pg_catalog.btrim(NEW.reason)) = 0 THEN
        RAISE EXCEPTION 'team_authority_readers: a reason is required' USING ERRCODE = '22004';
    END IF;
    NEW.added_at := pg_catalog.now();
    NEW.added_by := session_user;
    SELECT c.agent_id, c.client_type::text, c.status::text
      INTO v_agent, v_type, v_status
      FROM public.oauth_clients c WHERE c.id = NEW.client_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'team_authority_readers: no OAuth client has id %', NEW.client_id
            USING ERRCODE = '55000';
    END IF;
    IF v_type <> 'service' THEN
        RAISE EXCEPTION 'team_authority_readers: OAuth client % is a % client; only a service '
                        'client is registered', NEW.client_id, v_type USING ERRCODE = '55000';
    END IF;
    IF v_status <> 'active' THEN
        RAISE EXCEPTION 'team_authority_readers: OAuth client % is %, not active',
                        NEW.client_id, v_status USING ERRCODE = '55000';
    END IF;
    IF v_agent IS NULL THEN
        RAISE EXCEPTION 'team_authority_readers: OAuth client % has no agent yet (it has never '
                        'minted); register it after its first token', NEW.client_id
            USING ERRCODE = '55000';
    END IF;
    IF NEW.agent_id IS NULL THEN
        NEW.agent_id := v_agent;
    ELSIF NEW.agent_id <> v_agent THEN
        RAISE EXCEPTION 'team_authority_readers: OAuth client %''s agent is %, not %',
                        NEW.client_id, v_agent, NEW.agent_id USING ERRCODE = '55000';
    END IF;
    IF public.epigraph_is_human_operator(NEW.agent_id) THEN
        RAISE EXCEPTION 'team_authority_readers: agent % is a registered human operator',
                        NEW.agent_id USING ERRCODE = '55000';
    END IF;
    IF EXISTS (SELECT 1 FROM public.operator_links l
                WHERE l.agent_id = NEW.agent_id OR l.operator_id = NEW.agent_id) THEN
        RAISE EXCEPTION 'team_authority_readers: agent % holds or operates an operator link; a '
                        'reader is a service principal bound to no human', NEW.agent_id
            USING ERRCODE = '55000';
    END IF;
    IF EXISTS (SELECT 1 FROM public.oauth_clients c2
                WHERE c2.agent_id = NEW.agent_id AND c2.id <> NEW.client_id
                  AND c2.status <> 'revoked') THEN
        RAISE EXCEPTION 'team_authority_readers: agent % is also the agent of another OAuth '
                        'client that is not revoked; a registration names one client''s agent',
                        NEW.agent_id USING ERRCODE = '55000';
    END IF;
    IF EXISTS (SELECT 1 FROM public.system_agents s WHERE s.agent_id = NEW.agent_id) THEN
        RAISE EXCEPTION 'team_authority_readers: agent % is a registered system agent',
                        NEW.agent_id USING ERRCODE = '55000';
    END IF;
    IF EXISTS (SELECT 1 FROM public.team_authority_readers r
                WHERE r.agent_id = NEW.agent_id AND r.revoked_at IS NULL) THEN
        RAISE EXCEPTION 'team_authority_readers: agent % already has a live registration',
                        NEW.agent_id USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_team_authority_readers_guard_insert() FROM PUBLIC;

-- BEFORE UPDATE: the ONLY change a registration takes is its revoke, stamped
-- here; a revoked row takes no change at all.
CREATE FUNCTION public.epigraph_team_authority_readers_guard_update()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT public.epigraph_bypass() THEN
        RAISE EXCEPTION 'team_authority_readers: only a maintenance session revokes a reader'
            USING ERRCODE = '42501';
    END IF;
    IF OLD.revoked_at IS NOT NULL THEN
        RAISE EXCEPTION 'team_authority_readers: the registration of client % was REVOKED, and '
                        'revoke is final; nothing was changed', OLD.client_id
            USING ERRCODE = '55000';
    END IF;
    IF NEW.revoked_at IS NULL
       OR NEW.revoked_reason IS NULL OR pg_catalog.length(pg_catalog.btrim(NEW.revoked_reason)) = 0
       OR (NEW.client_id, NEW.agent_id, NEW.reason, NEW.added_at, NEW.added_by)
          IS DISTINCT FROM
          (OLD.client_id, OLD.agent_id, OLD.reason, OLD.added_at, OLD.added_by) THEN
        RAISE EXCEPTION 'team_authority_readers: a registration is only ever revoked (revoked_at '
                        'and a revoked_reason set); nothing was changed' USING ERRCODE = '55000';
    END IF;
    NEW.revoked_at := pg_catalog.now();
    NEW.revoked_by := session_user;
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_team_authority_readers_guard_update() FROM PUBLIC;

-- BEFORE DELETE: never, on any session. Revoke is final; a DELETE would let
-- a revoked row be removed and a fresh one added.
CREATE FUNCTION public.epigraph_team_authority_readers_refuse_delete()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    RAISE EXCEPTION 'team_authority_readers: a registration is never deleted (client %); revoke '
                    'it with epigraph_revoke_team_authority_reader', OLD.client_id
        USING ERRCODE = '55000';
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_team_authority_readers_refuse_delete() FROM PUBLIC;

-- AFTER INSERT / UPDATE: one `platform.` row per registration and per
-- revoke, whatever path wrote it (123's `security_events_platform_privileged`
-- admits it only from a privileged session or a maintenance-owned frame).
CREATE FUNCTION public.epigraph_team_authority_readers_audit()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    INSERT INTO public.security_events (event_type, agent_id, success, details)
    VALUES (CASE TG_OP WHEN 'INSERT' THEN 'platform.team_authority_reader_registered'
                       ELSE 'platform.team_authority_reader_revoked' END,
            NEW.agent_id, true,
            pg_catalog.jsonb_build_object(
                'client_id', NEW.client_id,
                'reason', CASE TG_OP WHEN 'INSERT' THEN NEW.reason ELSE NEW.revoked_reason END,
                'recorded_by', session_user,
                'migration', 431));
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_team_authority_readers_audit() FROM PUBLIC;

CREATE TRIGGER team_authority_readers_guard_insert
    BEFORE INSERT ON public.team_authority_readers
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_team_authority_readers_guard_insert();
CREATE TRIGGER team_authority_readers_guard_update
    BEFORE UPDATE ON public.team_authority_readers
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_team_authority_readers_guard_update();
CREATE TRIGGER team_authority_readers_refuse_delete
    BEFORE DELETE ON public.team_authority_readers
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_team_authority_readers_refuse_delete();
CREATE TRIGGER team_authority_readers_audit
    AFTER INSERT OR UPDATE ON public.team_authority_readers
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_team_authority_readers_audit();

-- -------------------------------------------------------------------
-- Register a reader. Maintenance only; audited by the table's trigger.
-- Idempotent for a live row of the same client, also under a concurrent
-- retry (the advisory lock is taken BEFORE the existence read). A revoked
-- row is not revived.
-- -------------------------------------------------------------------
CREATE FUNCTION public.epigraph_register_team_authority_reader(p_client uuid, p_reason text)
RETURNS TABLE (registered_now boolean, agent_id uuid, added_at timestamptz, added_by text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE
    v_row  public.team_authority_readers%ROWTYPE;
    v_rows integer := 0;
BEGIN
    IF p_client IS NULL OR p_reason IS NULL OR pg_catalog.length(pg_catalog.btrim(p_reason)) = 0 THEN
        RAISE EXCEPTION 'epigraph_register_team_authority_reader: the client and a reason are '
                        'required' USING ERRCODE = '22004';
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext('epigraph.operator_links'));
    SELECT * INTO v_row FROM public.team_authority_readers r WHERE r.client_id = p_client;
    IF NOT FOUND THEN
        INSERT INTO public.team_authority_readers (client_id, reason)
        VALUES (p_client, p_reason)
        ON CONFLICT (client_id) DO NOTHING;
        GET DIAGNOSTICS v_rows = ROW_COUNT;
        SELECT * INTO v_row FROM public.team_authority_readers r WHERE r.client_id = p_client;
    END IF;
    IF v_rows = 0 AND v_row.revoked_at IS NOT NULL THEN
        RAISE EXCEPTION 'epigraph_register_team_authority_reader: client % was registered and '
                        'REVOKED; a revoked registration is not revived', p_client
            USING ERRCODE = '55000';
    END IF;
    RETURN QUERY SELECT v_rows > 0, r.agent_id, r.added_at, r.added_by
                   FROM public.team_authority_readers r WHERE r.client_id = p_client;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_register_team_authority_reader(uuid, text) FROM PUBLIC;

-- Revoke a reader. Maintenance only; audited by the table's trigger; final.
CREATE FUNCTION public.epigraph_revoke_team_authority_reader(p_client uuid, p_reason text)
RETURNS TABLE (revoked_now boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_rows integer := 0;
BEGIN
    IF p_client IS NULL OR p_reason IS NULL OR pg_catalog.length(pg_catalog.btrim(p_reason)) = 0 THEN
        RAISE EXCEPTION 'epigraph_revoke_team_authority_reader: the client and a reason are '
                        'required' USING ERRCODE = '22004';
    END IF;
    UPDATE public.team_authority_readers r
       SET revoked_at = pg_catalog.now(), revoked_by = session_user, revoked_reason = p_reason
     WHERE r.client_id = p_client AND r.revoked_at IS NULL;
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    RETURN QUERY SELECT v_rows > 0;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_revoke_team_authority_reader(uuid, text) FROM PUBLIC;

-- -------------------------------------------------------------------
-- The read (section 2). VOLATILE: it writes its audit row.
-- -------------------------------------------------------------------
CREATE FUNCTION public.epigraph_team_authority(p_group uuid, p_agent uuid)
RETURNS TABLE (role text, live_operator uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_variable
DECLARE
    v_caller   uuid := public.epigraph_principal_id();
    v_admitted text;
    v_role     text;
    v_operator uuid;
BEGIN
    IF v_caller IS NOT NULL AND p_group IS NOT NULL AND p_agent IS NOT NULL THEN
        IF EXISTS (
            SELECT 1
              FROM public.team_authority_readers r
              JOIN public.oauth_clients c ON c.id = r.client_id
             WHERE r.agent_id = v_caller
               AND r.revoked_at IS NULL
               AND c.agent_id = v_caller
               AND c.status = 'active'
               AND c.client_type = 'service'
               AND NOT EXISTS (SELECT 1 FROM public.oauth_clients c2
                                WHERE c2.agent_id = v_caller AND c2.id <> r.client_id
                                  AND c2.status <> 'revoked')
               AND NOT EXISTS (SELECT 1 FROM public.operator_links l
                                WHERE l.agent_id = v_caller OR l.operator_id = v_caller)
               AND NOT EXISTS (SELECT 1 FROM public.system_agents s WHERE s.agent_id = v_caller)
               AND NOT public.epigraph_is_human_operator(v_caller)) THEN
            v_admitted := 'reader';
        ELSIF public.epigraph_is_group_admin(p_group) THEN
            v_admitted := 'group_admin';
        END IF;
    END IF;

    IF v_admitted IS NULL THEN
        v_role := 'refused';
    ELSE
        SELECT m.role INTO v_role
          FROM public.epigraph_live_memberships_unbound(p_agent) m
         WHERE m.group_id = p_group AND m.role IN ('admin', 'writer', 'reader')
         ORDER BY CASE m.role WHEN 'admin' THEN 0 WHEN 'writer' THEN 1 ELSE 2 END
         LIMIT 1;
        v_role := COALESCE(v_role, 'none');
        IF v_role <> 'none' THEN
            v_operator := public.epigraph_human_of(p_agent, true);
            IF v_operator = p_agent THEN
                v_operator := NULL;
            END IF;
        END IF;
    END IF;

    INSERT INTO public.security_events (event_type, agent_id, success, details)
    VALUES ('team_authority.read', v_caller, v_admitted IS NOT NULL,
            pg_catalog.jsonb_build_object(
                'group_id', p_group,
                'agent_id', p_agent,
                'admitted_as', v_admitted,
                'answered_role', CASE WHEN v_admitted IS NOT NULL THEN v_role END,
                'migration', 431));

    RETURN QUERY SELECT v_role, v_operator;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_team_authority(uuid, uuid) FROM PUBLIC;

-- -------------------------------------------------------------------
-- The audit prefix is privileged (section 3).
-- -------------------------------------------------------------------
CREATE POLICY security_events_team_authority_privileged ON public.security_events
    AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (
        lower(left(btrim(event_type), 15)) <> 'team_authority.'
        OR (((SELECT public.epigraph_bypass()) OR (SELECT public.epigraph_definer_bypass()))
            AND created_at = now()));

-- Ownership and grants, guarded as every such block since 060. Each
-- ALTER/GRANT names its function literally (tenancy_backfill.rs's static
-- re-own scan reads these statements).
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_team_authority_readers_guard_insert() '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_team_authority_readers_guard_update() '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_team_authority_readers_refuse_delete() '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_team_authority_readers_audit() '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_register_team_authority_reader(uuid, text) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_revoke_team_authority_reader(uuid, text) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_team_authority(uuid, uuid) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'GRANT EXECUTE ON FUNCTION '
                'public.epigraph_register_team_authority_reader(uuid, text) '
                'TO epigraph_maintenance';
        EXECUTE 'GRANT EXECUTE ON FUNCTION '
                'public.epigraph_revoke_team_authority_reader(uuid, text) '
                'TO epigraph_maintenance';
        -- The definers run as this role, so it holds the DML they issue; the
        -- table's own triggers hold a direct write to the same rules and audit.
        EXECUTE 'GRANT SELECT, INSERT ON public.team_authority_readers TO epigraph_maintenance';
        EXECUTE 'GRANT UPDATE (revoked_at, revoked_by, revoked_reason) '
                'ON public.team_authority_readers TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 431 functions '
                     'stay owned by the migration runner.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        -- 077's ALTER DEFAULT PRIVILEGES handed the app role DML on the new
        -- table; take all of it back (the read reaches the table through the
        -- definer only).
        EXECUTE 'REVOKE ALL ON public.team_authority_readers FROM epigraph_app';
        EXECUTE 'REVOKE EXECUTE ON FUNCTION '
                'public.epigraph_register_team_authority_reader(uuid, text) FROM epigraph_app';
        EXECUTE 'REVOKE EXECUTE ON FUNCTION '
                'public.epigraph_revoke_team_authority_reader(uuid, text) FROM epigraph_app';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_team_authority(uuid, uuid) '
                'TO epigraph_app';
    END IF;
END $$;
