-- 371: an admin-only, audited, reversible side link from a document ingest's
-- PERSON author record to the registered human it belongs to (backlog
-- 44146638, split 1/3 of a53ac5ca; operator ruling: option (c), the link now,
-- with no edge rewrite).
--
-- ===================================================================
-- 1. WHY
--
-- The document ingest attaches an author by a name- (or ORCID-) derived key
-- (`did_key_for_author`, migration 230's `seed-derived` class). When that
-- person later signs in, they are a second agent: their papers and the
-- claims their papers assert stay on the ingest record's card, and
-- `find_agent` answers two people. Nothing records "this author record is
-- that human". This file adds the record and the two admin verbs that write
-- it. The card and `find_agent` read it (the binary of this change); NOTHING
-- else does. In particular the link grants NO write authority: no supersede,
-- countersign, retract or evidence right over the record's claims, papers or
-- edges (no write door, policy or definer reads the table), and no edge,
-- claim or signature is written or changed by either verb.
--
-- ===================================================================
-- 2. THE RECORD: `agent_identity_links`
--
-- One row per link: the ingest record, the human, who approved it (the
-- admin's principal), a non-blank reason, `created_at`, and the revoke
-- (`revoked_at`, `revoked_by`, a non-blank `revoke_reason`). A link is LIVE
-- while `revoked_at IS NULL`; at most one live link per ingest record (the
-- partial unique index `agent_identity_links_one_live`), so an author record
-- belongs to at most one human at a time. A human may have several. Unlink
-- stamps the revoke and keeps the row, so a link can be re-made (a new row)
-- and the history stays.
--
-- Append-only short of disabling triggers (`epigraph_agent_identity_links_guard`,
-- `AIL09`, 55000): DELETE and TRUNCATE are refused; an UPDATE may only set the
-- revoke on a live row (every other column unchanged), and a revoke is final;
-- an INSERT carries no revoke and its `created_at` is now().
--
-- Row security is FORCEd and admits only a maintenance session and a
-- maintenance-owned definer frame (`epigraph_bypass()` OR
-- `epigraph_definer_bypass()`). The application role holds NO privilege on
-- the table (not even SELECT): it links and unlinks through the two verbs and
-- reads live links through the reader below.
--
-- ===================================================================
-- 3. THE VERBS
--
--   epigraph_link_agent_identity(p_ingest uuid, p_human uuid, p_reason text)
--     RETURNS TABLE (link_id uuid, ingest_agent_id uuid, human_agent_id uuid)
--   epigraph_unlink_agent_identity(p_link uuid, p_reason text)
--     RETURNS TABLE (link_id uuid, ingest_agent_id uuid, human_agent_id uuid)
--
-- WHO. The stamped principal must be a live instance admin
-- (`epigraph_is_instance_admin(principal)`: it holds `role:platform-custodian`
-- at the statement clock, on a READ COMMITTED or read-only transaction, 361)
-- and, while the admin-scope switch is armed (128), the session must also be
-- elevated (`epigraph_is_elevated()`). That admits only the actor 130's
-- recorder requires of a custodial act (its CUS04): 123's
-- `epigraph_live_role_assignment` answers no assignment for a principal that
-- is not (still) a registered human or that has an `operator_links` row. The
-- custodian's live assignment is the one the audit row names. A maintenance
-- session is not an admin here: the act needs a person to approve it.
--
-- REFUSALS, each changing nothing. The code opens the message; the SQLSTATE
-- is the standard one shown (the 310 pattern):
--   AIL01 (42501) no principal, or the principal is not a live instance admin
--         (elevated while armed);
--   AIL02 (22023) a missing argument, a blank reason, the same agent on both
--         sides, or an ingest id that names no agent;
--   AIL03 (22023) the ingest side is not a PERSON author record created by
--         document ingest: a role node, a registered system identity, an
--         organization node (`org:` display name, as the provenance route's
--         `find_or_create_org_agent` writes it, or the `organization`
--         label), a `derived` key (the unkeyed LLM identity, the OAuth
--         placeholder) or any agent with an OAuth client, a host-registered
--         identity (a prompt snapshot), an LLM agent (an LLM model on its
--         profile, or the legacy `mcp-llm-agent` source), an agent bound to
--         a human (operator link or client allowance, live or retired), or an
--         agent
--         with no in-force, ingest-written `authored -> paper` edge that the
--         ingest attached by NAME (no `explicit_agent_id`; pending
--         countersignature excluded). The key arms (the key is the name- or
--         ORCID-derived key of the record's STORED name or ORCID, and never
--         the legacy system constant, which 230 also classes seed-derived)
--         need BLAKE3, which PostgreSQL cannot compute (230's header): they are
--         decided by the one caller, `AgentIdentityLinkRepository::link_conn`,
--         with the same code, after this verb accepted the call and inside a
--         savepoint it rolls back to (the link and its audit row with it);
--   AIL04 (22023) the human side is not a registered human
--         (`epigraph_is_human_operator`: a live `human_operators` row with an
--         active human OAuth client);
--   AIL05 (22023) the ingest side is itself a human principal
--         (`epigraph_is_human_principal`): linking two humans, or the two
--         arguments swapped;
--   AIL06 (55000) the ingest record already has a live link (to this human or
--         another): unlink it first;
--   AIL07 (22023) unlink: no link with that id;
--   AIL08 (55000) unlink: the link is already revoked.
--
-- AUDIT. Each successful act writes ONE `security_events` row
-- `platform.custodial_act` (123's custodial-act shape: the assignment, the
-- role, its window, the actor, the act `agent.identity_link` /
-- `agent.identity_unlink`, target type `agent`, the ingest record as target,
-- details with the link id, the human and the reason, `recorded_by`
-- session_user). Written by the definer frame, which 123's reserved-prefix
-- policy admits (`epigraph_definer_bypass()`, stamped now()); the platform
-- audit reader (`epigraph_platform_audit`) returns it. Not through
-- `epigraph_record_custodial_act`: that recorder's act list is closed and
-- re-stating 130's body (its ELV09 / ELV10 passkey rules) to widen it would
-- make every later re-statement start from this file.
--
-- ===================================================================
-- 4. THE READER
--
--   epigraph_agent_identity_links_of(p_agents uuid[])
--     RETURNS TABLE (link_id uuid, ingest_agent_id uuid, human_agent_id uuid,
--                    created_at timestamptz)
--
-- The LIVE links with either side in `p_agents` (at most 200 ids, AIL02),
-- each returned only when the session may see the human NAMED (309's
-- `epigraph_human_named_to_viewer`, on the stamped session) or is
-- privileged. A link names its human by the ingest record's real name, so a
-- link to a human the caller may not see named is withheld entirely: the
-- card and `find_agent` then read exactly as without the link.
--
-- SHAPE. The four definers (the two verbs, the reader and the admin gate
-- they share) are SECURITY DEFINER on 172's path (`pg_catalog, pg_temp`,
-- every name qualified); owner `epigraph_maintenance`; EXECUTE revoked from
-- PUBLIC; the verbs and the reader granted to `epigraph_app` (the REST routes
-- and MCP tools call them on a stamped transaction), the gate to nobody. WHAT THEY TRUST: the stamped
-- `epigraph.principal_id`, which any login holding the application DSN can
-- set (the trust class of 239's admin arm and of every principal-keyed act).
--
-- The table carries no tenancy columns and no `claim_id`, so it is outside
-- the generated protected set (`tenancy_coverage.rs`); it is FORCEd and
-- registered with the FORCEd-set ratchets on 356's precedent.
--
-- ===================================================================
-- 5. UNDO
--
-- `docs/runbooks/371-undo.sql` drops the table (its triggers, policies and
-- index) and the five functions. Roll back the binary first: its card,
-- `find_agent` and the link routes and tools call the reader and the verbs.
-- The `platform.custodial_act` rows stay (`security_events` is immutable, 082).
-- **Applied to throwaway databases only, NOT to any deployed database.**

SET LOCAL lock_timeout = '3s';

CREATE TABLE public.agent_identity_links (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    ingest_agent_id uuid NOT NULL REFERENCES public.agents(id) ON DELETE RESTRICT,
    human_agent_id  uuid NOT NULL REFERENCES public.agents(id) ON DELETE RESTRICT,
    approved_by     uuid NOT NULL REFERENCES public.agents(id) ON DELETE RESTRICT,
    reason          text NOT NULL CONSTRAINT agent_identity_links_reason_present
                        CHECK (length(btrim(reason)) > 0),
    created_at      timestamptz NOT NULL DEFAULT now(),
    revoked_at      timestamptz,
    revoked_by      uuid REFERENCES public.agents(id) ON DELETE RESTRICT,
    revoke_reason   text,
    CONSTRAINT agent_identity_links_two_agents CHECK (ingest_agent_id <> human_agent_id),
    CONSTRAINT agent_identity_links_revoke_shape CHECK (
        (revoked_at IS NULL AND revoked_by IS NULL AND revoke_reason IS NULL)
        OR (revoked_at IS NOT NULL AND revoked_by IS NOT NULL
            AND revoke_reason IS NOT NULL AND length(btrim(revoke_reason)) > 0))
);
COMMENT ON TABLE public.agent_identity_links IS
    'Migration 371: an admin-approved, audited, reversible link from a document ingest''s '
    'person author record to its registered human. Display only (the agent card and '
    'find_agent); confers no write authority. Written only through '
    'epigraph_link_agent_identity / epigraph_unlink_agent_identity; append-only.';
REVOKE ALL ON public.agent_identity_links FROM PUBLIC;

CREATE UNIQUE INDEX agent_identity_links_one_live
    ON public.agent_identity_links (ingest_agent_id) WHERE revoked_at IS NULL;
CREATE INDEX agent_identity_links_by_human
    ON public.agent_identity_links (human_agent_id) WHERE revoked_at IS NULL;

-- BEFORE INSERT / UPDATE / DELETE, and BEFORE TRUNCATE: AIL09 (section 2).
-- INVOKER: it runs as the writer, a maintenance session or a
-- maintenance-owned definer; the application role cannot reach the table.
CREATE OR REPLACE FUNCTION public.epigraph_agent_identity_links_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_OP = 'DELETE' OR TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'AIL09: agent_identity_links rows are append-only (migration 371); % '
                        'refused. End a link with epigraph_unlink_agent_identity', TG_OP
            USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.revoked_at IS NOT NULL OR NEW.revoked_by IS NOT NULL
           OR NEW.revoke_reason IS NOT NULL THEN
            RAISE EXCEPTION 'AIL09: a link is recorded live; end it with '
                            'epigraph_unlink_agent_identity'
                USING ERRCODE = '55000';
        END IF;
        IF NEW.created_at IS DISTINCT FROM pg_catalog.now() THEN
            RAISE EXCEPTION 'AIL09: created_at is recorded by the database (now()); a link '
                            'does not supply it'
                USING ERRCODE = '55000';
        END IF;
        RETURN NEW;
    END IF;
    IF OLD.revoked_at IS NOT NULL THEN
        RAISE EXCEPTION 'AIL09: link % is revoked, and a revoke is final', OLD.id
            USING ERRCODE = '55000';
    END IF;
    IF NEW.revoked_at IS NULL OR NEW.revoked_at <> pg_catalog.now()
       OR NEW.revoked_by IS NULL
       OR NEW.revoke_reason IS NULL OR pg_catalog.length(pg_catalog.btrim(NEW.revoke_reason)) = 0
       OR (NEW.id, NEW.ingest_agent_id, NEW.human_agent_id, NEW.approved_by, NEW.reason,
           NEW.created_at)
          IS DISTINCT FROM
          (OLD.id, OLD.ingest_agent_id, OLD.human_agent_id, OLD.approved_by, OLD.reason,
           OLD.created_at) THEN
        RAISE EXCEPTION 'AIL09: a link is only ever revoked (revoked_at = now(), revoked_by, '
                        'a revoke_reason), nothing else; nothing was changed'
            USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_agent_identity_links_guard() FROM PUBLIC;

CREATE TRIGGER agent_identity_links_guard
    BEFORE INSERT OR UPDATE OR DELETE ON public.agent_identity_links
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_agent_identity_links_guard();
CREATE TRIGGER agent_identity_links_no_truncate
    BEFORE TRUNCATE ON public.agent_identity_links
    FOR EACH STATEMENT EXECUTE FUNCTION public.epigraph_agent_identity_links_guard();

ALTER TABLE public.agent_identity_links ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.agent_identity_links FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_identity_links_privileged_read ON public.agent_identity_links
    FOR SELECT TO PUBLIC
    USING ((SELECT public.epigraph_bypass()) OR (SELECT public.epigraph_definer_bypass()));
CREATE POLICY agent_identity_links_privileged_insert ON public.agent_identity_links
    FOR INSERT TO PUBLIC
    WITH CHECK ((SELECT public.epigraph_bypass()) OR (SELECT public.epigraph_definer_bypass()));
CREATE POLICY agent_identity_links_privileged_update ON public.agent_identity_links
    FOR UPDATE TO PUBLIC
    USING ((SELECT public.epigraph_bypass()) OR (SELECT public.epigraph_definer_bypass()))
    WITH CHECK ((SELECT public.epigraph_bypass()) OR (SELECT public.epigraph_definer_bypass()));

-- The admin gate both verbs share (section 3, WHO): the caller's live
-- custodian assignment, or AIL01. Internal: EXECUTE for the owner only.
CREATE OR REPLACE FUNCTION public.epigraph_agent_identity_link_admin()
RETURNS public.role_assignments
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_principal uuid := public.epigraph_principal_id();
    v_row       public.role_assignments%ROWTYPE;
BEGIN
    IF v_principal IS NULL
       OR NOT COALESCE(public.epigraph_is_instance_admin(v_principal), false)
       OR (COALESCE(public.epigraph_admin_scopes_armed(), false)
           AND NOT COALESCE(public.epigraph_is_elevated(), false)) THEN
        RAISE EXCEPTION 'AIL01: linking an author record to a person is an instance admin''s '
                        'act (a live role:platform-custodian, elevated while admin scopes are '
                        'armed); nothing was changed'
            USING ERRCODE = '42501';
    END IF;
    SELECT * INTO v_row
      FROM public.role_assignments ra
     WHERE ra.role = 'role:platform-custodian'
       AND ra.holder_person_id = v_principal
       AND ra.revoked_at IS NULL
       AND ra.valid_from <= pg_catalog.clock_timestamp()
       AND (ra.valid_to IS NULL OR pg_catalog.clock_timestamp() < ra.valid_to)
     ORDER BY ra.valid_from DESC, ra.id
     LIMIT 1;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'AIL01: linking an author record to a person is an instance admin''s '
                        'act, and no live role:platform-custodian assignment of the caller was '
                        'found; nothing was changed'
            USING ERRCODE = '42501';
    END IF;
    RETURN v_row;
END $$;
REVOKE ALL ON FUNCTION public.epigraph_agent_identity_link_admin() FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.epigraph_link_agent_identity(
    p_ingest uuid, p_human uuid, p_reason text)
RETURNS TABLE (link_id uuid, ingest_agent_id uuid, human_agent_id uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE
    v_admin  public.role_assignments%ROWTYPE;
    v_agent  public.agents%ROWTYPE;
    v_link   uuid;
    v_why    text;
BEGIN
    v_admin := public.epigraph_agent_identity_link_admin();
    IF p_ingest IS NULL OR p_human IS NULL OR p_reason IS NULL
       OR pg_catalog.length(pg_catalog.btrim(p_reason)) = 0 THEN
        RAISE EXCEPTION 'AIL02: the author record, the person and a reason are required; '
                        'nothing was changed'
            USING ERRCODE = '22023';
    END IF;
    IF p_ingest = p_human THEN
        RAISE EXCEPTION 'AIL02: the author record and the person are the same agent; nothing '
                        'was changed'
            USING ERRCODE = '22023';
    END IF;
    -- Two concurrent links of one record meet the partial unique index,
    -- answered AIL06 below.
    SELECT * INTO v_agent FROM public.agents a WHERE a.id = p_ingest;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'AIL02: no agent %; nothing was changed', p_ingest
            USING ERRCODE = '22023';
    END IF;

    -- Both humans (or the arguments swapped): a person's own principal is
    -- never an ingest record.
    IF public.epigraph_is_human_principal(p_ingest) THEN
        RAISE EXCEPTION 'AIL05: % is a person''s own principal, not a document ingest''s author '
                        'record; two people are never linked (and the author record comes '
                        'first); nothing was changed', p_ingest
            USING ERRCODE = '22023';
    END IF;

    -- The ingest side must be a PERSON author record the document ingest
    -- created (section 3, AIL03). Each arm names what the agent is instead.
    v_why := CASE
        WHEN v_agent.agent_type = 'role' THEN 'a role node'
        WHEN EXISTS (SELECT 1 FROM public.system_agents s WHERE s.agent_id = p_ingest)
            THEN 'a registered system identity'
        WHEN v_agent.display_name LIKE 'org:%'
             OR COALESCE(v_agent.labels @> ARRAY['organization']::text[], false)
            THEN 'an organization node'
        WHEN v_agent.key_kind = 'derived'
            THEN 'a derived key (the unkeyed LLM identity or an OAuth placeholder)'
        WHEN EXISTS (SELECT 1 FROM public.oauth_clients c WHERE c.agent_id = p_ingest)
            THEN 'an OAuth principal'
        WHEN EXISTS (SELECT 1 FROM public.agent_prompt_snapshots ps WHERE ps.agent_id = p_ingest)
            THEN 'a host-registered agent identity'
        WHEN COALESCE(v_agent.properties ? 'llm_model', false)
             OR COALESCE(v_agent.properties ->> 'source' = 'mcp-llm-agent', false)
            THEN 'an LLM agent'
        WHEN public.epigraph_human_of(p_ingest, false) IS NOT NULL
            THEN 'an agent bound to a human (an operator link or client allowance)'
        WHEN NOT EXISTS (
            SELECT 1 FROM public.edges e
             WHERE e.source_id = p_ingest AND e.source_type = 'agent'
               AND e.relationship = 'authored' AND e.target_type = 'paper'
               AND (e.valid_to IS NULL OR e.valid_to > pg_catalog.now())
               AND ((e.properties ->> 'ingest_written') IS NOT NULL
                    OR e.labels @> ARRAY['epigraph:ingest_written']::text[])
               AND (e.properties ->> 'explicit_agent_id') IS NULL
               AND COALESCE(e.properties ->> 'pending_countersign', 'false') <> 'true')
            THEN 'an agent with no in-force authorship a document ingest attached by name'
        ELSE NULL
    END;
    IF v_why IS NOT NULL THEN
        RAISE EXCEPTION 'AIL03: % is %, not a person author record created by document ingest; '
                        'nothing was changed', p_ingest, v_why
            USING ERRCODE = '22023';
    END IF;

    IF NOT public.epigraph_is_human_operator(p_human) THEN
        RAISE EXCEPTION 'AIL04: % is not a registered human (a live human operator with an '
                        'active human client); nothing was changed', p_human
            USING ERRCODE = '22023';
    END IF;

    IF EXISTS (SELECT 1 FROM public.agent_identity_links l
                WHERE l.ingest_agent_id = p_ingest AND l.revoked_at IS NULL) THEN
        RAISE EXCEPTION 'AIL06: author record % already has a live link to a person; unlink '
                        'it first; nothing was changed', p_ingest
            USING ERRCODE = '55000';
    END IF;

    BEGIN
        INSERT INTO public.agent_identity_links (ingest_agent_id, human_agent_id, approved_by,
                                                 reason)
        VALUES (p_ingest, p_human, v_admin.holder_person_id, p_reason)
        RETURNING id INTO v_link;
    EXCEPTION WHEN unique_violation THEN
        RAISE EXCEPTION 'AIL06: author record % already has a live link to a person; unlink '
                        'it first; nothing was changed', p_ingest
            USING ERRCODE = '55000';
    END;

    INSERT INTO public.security_events (event_type, agent_id, success, details)
    VALUES ('platform.custodial_act', v_admin.holder_person_id, true,
            pg_catalog.jsonb_build_object(
                'assignment_id', v_admin.id, 'role', v_admin.role,
                'valid_from', v_admin.valid_from, 'valid_to', v_admin.valid_to,
                'actor', v_admin.holder_person_id, 'act', 'agent.identity_link',
                'target_type', 'agent', 'target', p_ingest,
                'details', pg_catalog.jsonb_build_object('link_id', v_link, 'human', p_human,
                                                         'reason', p_reason,
                                                         'migration', 371),
                'recorded_by', session_user::text,
                'confirmation', 'none'));

    RETURN QUERY SELECT v_link, p_ingest, p_human;
END $$;
REVOKE ALL ON FUNCTION public.epigraph_link_agent_identity(uuid, uuid, text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.epigraph_unlink_agent_identity(p_link uuid, p_reason text)
RETURNS TABLE (link_id uuid, ingest_agent_id uuid, human_agent_id uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE
    v_admin public.role_assignments%ROWTYPE;
    v_row   public.agent_identity_links%ROWTYPE;
BEGIN
    v_admin := public.epigraph_agent_identity_link_admin();
    IF p_link IS NULL OR p_reason IS NULL OR pg_catalog.length(pg_catalog.btrim(p_reason)) = 0 THEN
        RAISE EXCEPTION 'AIL02: the link and a reason are required; nothing was changed'
            USING ERRCODE = '22023';
    END IF;
    SELECT * INTO v_row FROM public.agent_identity_links l WHERE l.id = p_link FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'AIL07: no identity link %; nothing was changed', p_link
            USING ERRCODE = '22023';
    END IF;
    IF v_row.revoked_at IS NOT NULL THEN
        RAISE EXCEPTION 'AIL08: identity link % is already unlinked; nothing was changed', p_link
            USING ERRCODE = '55000';
    END IF;

    UPDATE public.agent_identity_links l
       SET revoked_at = pg_catalog.now(), revoked_by = v_admin.holder_person_id,
           revoke_reason = p_reason
     WHERE l.id = p_link;

    INSERT INTO public.security_events (event_type, agent_id, success, details)
    VALUES ('platform.custodial_act', v_admin.holder_person_id, true,
            pg_catalog.jsonb_build_object(
                'assignment_id', v_admin.id, 'role', v_admin.role,
                'valid_from', v_admin.valid_from, 'valid_to', v_admin.valid_to,
                'actor', v_admin.holder_person_id, 'act', 'agent.identity_unlink',
                'target_type', 'agent', 'target', v_row.ingest_agent_id,
                'details', pg_catalog.jsonb_build_object('link_id', p_link,
                                                         'human', v_row.human_agent_id,
                                                         'reason', p_reason,
                                                         'migration', 371),
                'recorded_by', session_user::text,
                'confirmation', 'none'));

    RETURN QUERY SELECT v_row.id, v_row.ingest_agent_id, v_row.human_agent_id;
END $$;
REVOKE ALL ON FUNCTION public.epigraph_unlink_agent_identity(uuid, text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.epigraph_agent_identity_links_of(p_agents uuid[])
RETURNS TABLE (link_id uuid, ingest_agent_id uuid, human_agent_id uuid,
               created_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER ROWS 4
SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
BEGIN
    IF pg_catalog.cardinality(COALESCE(p_agents, ARRAY[]::uuid[])) > 200 THEN
        RAISE EXCEPTION 'AIL02: at most 200 agents per identity-link read'
            USING ERRCODE = '22023';
    END IF;
    RETURN QUERY
        SELECT l.id, l.ingest_agent_id, l.human_agent_id, l.created_at
          FROM public.agent_identity_links l
         WHERE l.revoked_at IS NULL
           AND (l.ingest_agent_id = ANY(p_agents) OR l.human_agent_id = ANY(p_agents))
           AND (public.epigraph_bypass()
                OR public.epigraph_human_named_to_viewer(l.human_agent_id))
         ORDER BY l.human_agent_id, l.created_at, l.id;
END $$;
REVOKE ALL ON FUNCTION public.epigraph_agent_identity_links_of(uuid[]) FROM PUBLIC;

-- ===================================================================
-- OWNERSHIP AND GRANTS, guarded as every such block since 060 is. 077's
-- default privileges hand the application role DML on a new table: taken
-- back here, all of it (not even SELECT).
-- ===================================================================
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_agent_identity_link_admin() '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_link_agent_identity(uuid, uuid, text) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_unlink_agent_identity(uuid, text) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_agent_identity_links_of(uuid[]) '
                'OWNER TO epigraph_maintenance';
        -- The definers run as this role, so it holds the DML they issue (no
        -- DELETE: nobody deletes a link).
        EXECUTE 'GRANT SELECT, INSERT ON public.agent_identity_links TO epigraph_maintenance';
        EXECUTE 'GRANT UPDATE (revoked_at, revoked_by, revoke_reason) '
                'ON public.agent_identity_links TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 371 identity-link '
                     'definers stay owned by the migration runner.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'REVOKE ALL ON public.agent_identity_links FROM epigraph_app';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_link_agent_identity(uuid, uuid, text) '
                'TO epigraph_app';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_unlink_agent_identity(uuid, text) '
                'TO epigraph_app';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_agent_identity_links_of(uuid[]) '
                'TO epigraph_app';
    END IF;
END $$;
