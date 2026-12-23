-- Migration 439: the MCP server's `claims:admin` borrow is RECORDED by a
-- definer, the recorded borrow credits the calling admin across humans, and
-- the inherited-successor relief is removed (ownership P5, first half;
-- backlog 96c04e99 part, 09c2f9d0 part 1; umbrella 2e2c3ec3).
--
-- ===================================================================
-- 1. WHY
-- ===================================================================
--
-- `supersede_claim`, `mark_duplicate` and `retract_claim` admit a
-- `claims:admin` caller on a claim whose owner group it does not write by
-- BORROWING the MCP server's own agent: the act runs on a transaction stamped
-- as that agent (`begin_claim_act` in crates/epigraph-mcp/src/tools/
-- supersede.rs). Since 389 the transaction names the caller in the
-- self-settable setting `epigraph.borrow_actor_id`, and the claims trigger
-- binds THAT agent: bound to a human (`OPL01`) and a writer of the owner
-- group through its own human (`OPL02`). So a `claims:admin` caller whose
-- human does not write the group was refused, which contradicts the
-- ruling eeef48e0: the calling admin is credited, and the
-- cross-human attribution check is amended for this one RECORDED arm. And
-- nothing recorded the borrow: the database could not tell a borrow from any
-- session that set the setting.
--
-- Separately, 185's INHERITED-SUCCESSOR RELIEF (`IF TG_OP = 'INSERT' AND
-- v_inherited`) checked an INSERT that restates a retired predecessor under
-- that predecessor's author on its WRITER alone, never attributing the
-- inherited author to the writer's human. It existed for the supersede act,
-- which credited the predecessor's author. Since ownership P3 the act
-- credits its writer, so no act writes that shape any more, and the relief
-- only lets a raw application INSERT credit another human's agent with a
-- successor (backlog 09c2f9d0).
--
-- ===================================================================
-- 2. WHAT THIS FILE CHANGES
-- ===================================================================
--
-- 2a. THE MCP SERVER ROLE. `system_agents_role_known` (148, widened by 208)
--     gains 'mcp-server': the agent the MCP server stamps a borrow with.
--     Registration is 148's own, unchanged: maintenance only, audited,
--     immutable, and refused by 148/352's guard for an agent that operates
--     another, is a human operator, a platform role node, holds a retired
--     operator link, is the principal of a non-revoked OAuth client or holds
--     an agent client's key. One row per role, so one MCP server agent.
--
-- 2b. THE RECORD. `admin_borrow_acts (txid, claim, caller, server_agent,
--     client_id, recorded_at)`, one row per borrowed act, keyed (txid,
--     claim). Row security FORCEd with privileged policies only (356's
--     posture): a maintenance session and a maintenance-owned definer frame
--     read and insert; nobody updates or deletes it; the application role
--     holds no privilege on it at all.
--
-- 2c. THE RECORDER. `epigraph_record_admin_borrow(p_caller, p_client_id,
--     p_claim)`, maintenance-owned SECURITY DEFINER on `pg_catalog, pg_temp`,
--     EXECUTE to `epigraph_app`. It refuses (nothing written):
--       * ABR01 (22004) a NULL argument;
--       * ABR02 (42501) unless the session principal is the registered
--         'mcp-server' system agent (no `epigraph_bypass()` or superuser arm:
--         a maintenance or superuser session is refused the same);
--       * ADM02 (42501) unless `p_client_id` is an ACTIVE `oauth_clients` row
--         bound to `p_caller` that grants `claims:admin` (111's predicate, as
--         112/252's audit definer and `SecurityEventRepository::
--         admin_grant_is_live` read it).
--     Then it writes one `security_events` row 'claims.admin_borrow'
--     attributed to the caller (details: the claim, the client, the server
--     agent, the transaction) and the record (txid_current(), claim, caller,
--     principal, client). A second record of the same claim on the same
--     transaction is refused by the key (23505). A RESTRICTIVE insert policy
--     reserves that event type to the definer (and a privileged session), so
--     no application session forges the audit row.
--
-- 2d. THE CLAIMS TRIGGER (re-states 389's
--     `epigraph_claims_require_operator_binding()`; deltas marked `439:`):
--       * THE RECORDED ARM. On a stamped INSERT naming
--         `supersedes`, a record for (txid_current(), NEW.supersedes) whose
--         server agent is the session principal makes its caller the writer
--         (in place of the setting and of the stamp). When the successor is
--         credited to that caller (ownership P3: the act credits its writer),
--         the trigger keeps `epigraph_require_bound_author` (OPL01: the
--         credited admin must be bound to a human), the caller's own declared
--         claim_write scope in the group (370's AGS01) and, armed, 166's
--         role-holder rule (ROL01); it relieves only the membership test of
--         the caller's writer scope (OPL02), the cross-human check ruling
--         eeef48e0 lifts for an audited borrow. Row security still evaluates
--         the stamp, so the borrow still needs the server agent to write the
--         group. A successor credited to anyone else meets the writer branch,
--         bound on the recorded caller, as before. A record for another
--         claim, from another transaction, or recorded under another session
--         principal never matches.
--       * THE RELIEF IS REMOVED. A non-privileged INSERT whose writer is not
--         its author always meets `epigraph_require_attributable`, inherited
--         shape or not (166's ROL01 relief for a RETIRED inherited author is
--         kept inside that function). A privileged session's custodial
--         revision is untouched (the first branch).
--     Unchanged: every code and message, every other branch, 389's setting
--     (still the transport for an unrecorded borrow and for 398's retirement
--     record; a later change replaces it with the record).
--
-- 2e. THE DEFERRAL DEFINER (re-states 398's
--     `epigraph_record_cascade_deferral(...)`; one delta, marked `439`). It
--     attributed a non-privileged deferral to the session principal and
--     refused any other name (CX02), so on a borrow the deferred cascade, and
--     the applied row its replay writes, named the lending server agent. A
--     supersede, dedup or retraction deferral may now also name the CALLER of
--     a borrow recorded for its own subject, on its own transaction, under
--     its own session principal. Everyone else is still CX02: a record of
--     another claim, another caller or an earlier transaction, and the
--     setting alone. A consolidation (its subject is the merged claim, never
--     a borrowed one), a match retirement and an edge retraction have no
--     borrow and are unchanged.
--
-- ===================================================================
-- 3. PRECONDITIONS, MECHANICS AND UNDO
-- ===================================================================
--
-- Refuses (55000, nothing changed) unless the trigger function carries 389's
-- body (md5 of `prosrc` 9c575e0cd939487c9d866b234c962868), the deferral
-- definer carries 398's (md5 7199c3168a4bcd884ac9edaeecb3fc82) and the role
-- CHECK is 208's (`role IN ('workflow-ingest', 'legacy-ingest')`). A later
-- migration that re-bodies either function starts from the body here. Owners
-- re-asserted below; the trigger function stays registered at 122 and the
-- deferral definer at 117 in `tenancy_backfill.rs`.
--
-- `docs/runbooks/439-undo.sql` restores 389's and 398's bodies, drops the
-- recorder and the table, and narrows the CHECK back only while no 'mcp-server' row exists
-- (a registration is immutable). Roll the binary back FIRST: a binary that
-- records a borrow is refused on every borrow once the recorder is gone.
--
-- ===================================================================
-- 4. DEPLOY ORDER (OPERATOR STEPS)
-- ===================================================================
--
--   1. The ownership P3 binary is live (the supersede act credits its
--      writer). Before it, the act still writes the inherited shape, and
--      without the relief every non-author supersede is refused.
--   2. Measure: inherited-shape successors written by a non-author in the
--      last 30 days (the act edge's source is not the successor's author).
--      Must be 0.
--   3. Apply this migration.
--   4. REGISTER THE MCP SERVER AGENT, on the maintenance DSN (an operator
--      step; no migration names an agent):
--        epigraph-operator register-system-agent --role mcp-server \
--            --agent <the HTTP MCP server's own agent> --key-not-legacy-ok \
--            --reason TEXT --apply
--      The agent is the one the borrow stamps (`Ctx::agent_id`, the
--      server's identity key; the signer in the single-key modes).
--   5. Deploy the binary that records the borrow. Before step 4, every
--      borrow is refused ABR02 (the act writes nothing); nothing else
--      changes.

SET LOCAL lock_timeout = '3s';

-- -------------------------------------------------------------------
-- Preconditions.
-- -------------------------------------------------------------------
DO $$
DECLARE
    v_found text;
BEGIN
    SELECT md5(p.prosrc) INTO v_found FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_claims_require_operator_binding()');
    IF v_found IS DISTINCT FROM '9c575e0cd939487c9d866b234c962868' THEN
        RAISE EXCEPTION '439: public.epigraph_claims_require_operator_binding() is not the body '
                        '439 re-states (389''s, md5 9c575e0cd939487c9d866b234c962868); found '
                        'md5 %. Another migration re-bodied it, or 389 is not applied; nothing '
                        'was changed', COALESCE(v_found, '(absent)')
            USING ERRCODE = '55000',
                  HINT = 'Apply a reconciling migration that re-states the trigger body with '
                         'every delta instead of this one.';
    END IF;
    SELECT md5(p.prosrc) INTO v_found FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure(
         'public.epigraph_record_cascade_deferral(text, uuid, uuid, uuid, uuid[], jsonb, text)');
    IF v_found IS DISTINCT FROM '7199c3168a4bcd884ac9edaeecb3fc82' THEN
        RAISE EXCEPTION '439: public.epigraph_record_cascade_deferral is not the body 439 '
                        're-states (398''s, md5 7199c3168a4bcd884ac9edaeecb3fc82); found md5 %. '
                        'Another migration re-bodied it, or 398 is not applied; nothing was '
                        'changed', COALESCE(v_found, '(absent)')
            USING ERRCODE = '55000',
                  HINT = 'Apply a reconciling migration that re-states the deferral definer '
                         'with every delta instead of this one.';
    END IF;
    SELECT pg_catalog.pg_get_constraintdef(c.oid) INTO v_found
      FROM pg_catalog.pg_constraint c
     WHERE c.conrelid = 'public.system_agents'::regclass
       AND c.conname = 'system_agents_role_known';
    IF v_found IS DISTINCT FROM
       'CHECK ((role = ANY (ARRAY[''workflow-ingest''::text, ''legacy-ingest''::text])))' THEN
        RAISE EXCEPTION '439: system_agents_role_known is not the CHECK 439 re-states (208''s, '
                        'role IN (''workflow-ingest'', ''legacy-ingest'')); found %. Another '
                        'migration re-stated it; nothing was changed', COALESCE(v_found, '(absent)')
            USING ERRCODE = '55000',
                  HINT = 'Apply a reconciling migration that re-states the CHECK with every '
                         'role instead of this one.';
    END IF;
END $$;

-- -------------------------------------------------------------------
-- 2a. The 'mcp-server' role.
-- -------------------------------------------------------------------
ALTER TABLE public.system_agents
    DROP CONSTRAINT system_agents_role_known,
    ADD CONSTRAINT system_agents_role_known
        CHECK (role IN ('workflow-ingest', 'legacy-ingest', 'mcp-server'));

-- -------------------------------------------------------------------
-- 2b. The record.
-- -------------------------------------------------------------------
CREATE TABLE public.admin_borrow_acts (
    txid         bigint      NOT NULL,
    claim        uuid        NOT NULL,
    caller       uuid        NOT NULL,
    server_agent uuid        NOT NULL,
    client_id    uuid        NOT NULL,
    recorded_at  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT admin_borrow_acts_pkey PRIMARY KEY (txid, claim)
);
COMMENT ON TABLE public.admin_borrow_acts IS
    'Migration 439: one row per claims:admin borrow of the MCP server''s stamp, written only by '
    'epigraph_record_admin_borrow on the borrowed transaction (txid_current()), read by the '
    'claims trigger. Append-only; the application role holds no privilege on it.';
REVOKE ALL ON public.admin_borrow_acts FROM PUBLIC;

ALTER TABLE public.admin_borrow_acts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.admin_borrow_acts FORCE ROW LEVEL SECURITY;
CREATE POLICY admin_borrow_acts_privileged_read ON public.admin_borrow_acts
    FOR SELECT TO PUBLIC
    USING ((SELECT public.epigraph_bypass()) OR (SELECT public.epigraph_definer_bypass()));
CREATE POLICY admin_borrow_acts_privileged_insert ON public.admin_borrow_acts
    FOR INSERT TO PUBLIC
    WITH CHECK ((SELECT public.epigraph_bypass()) OR (SELECT public.epigraph_definer_bypass()));

-- -------------------------------------------------------------------
-- 2c. The recorder.
-- -------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.epigraph_record_admin_borrow(
    p_caller uuid, p_client_id uuid, p_claim uuid)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_server uuid := public.epigraph_principal_id();
    v_txid   bigint := pg_catalog.txid_current();
BEGIN
    IF p_caller IS NULL OR p_client_id IS NULL OR p_claim IS NULL THEN
        RAISE EXCEPTION 'ABR01: a claims:admin borrow is recorded with its caller, the caller''s '
                        'client and the claim; nothing was written'
            USING ERRCODE = '22004';
    END IF;
    -- The SESSION PRINCIPAL must be the registered MCP server agent: the
    -- borrow lends that agent's stamp, and only the server records it. No
    -- privileged arm: a maintenance or superuser session borrows nothing.
    IF v_server IS NULL
       OR NOT EXISTS (SELECT 1 FROM public.system_agents s
                       WHERE s.agent_id = v_server AND s.role = 'mcp-server') THEN
        RAISE EXCEPTION 'ABR02: the session principal % is not the registered MCP server agent '
                        '(system_agents role mcp-server); only that agent''s borrowed '
                        'transaction records a claims:admin borrow; nothing was written',
                        COALESCE(v_server::text, '(none)')
            USING ERRCODE = '42501',
                  HINT = 'Register the server agent on the maintenance DSN: epigraph-operator '
                         'register-system-agent --role mcp-server.';
    END IF;
    -- 111's ADM02 predicate: the caller's token's client record is active,
    -- bound to the caller and still grants claims:admin.
    IF NOT EXISTS (
        SELECT 1 FROM public.oauth_clients c
         WHERE c.id = p_client_id
           AND c.agent_id = p_caller
           AND c.status = 'active'
           AND 'claims:admin' = ANY (c.granted_scopes)) THEN
        RAISE EXCEPTION 'ADM02: principal % holds no active claims:admin grant through '
                        'client %; nothing was written', p_caller, p_client_id
            USING ERRCODE = '42501';
    END IF;

    INSERT INTO public.security_events (event_type, agent_id, success, details)
    VALUES (
        'claims.admin_borrow',
        p_caller,
        true,
        pg_catalog.jsonb_build_object(
            'admin_agent_id',  p_caller,
            'client_id',       p_client_id,
            'claim_id',        p_claim,
            'server_agent_id', v_server,
            'txid',            v_txid));
    INSERT INTO public.admin_borrow_acts (txid, claim, caller, server_agent, client_id)
    VALUES (v_txid, p_claim, p_caller, v_server, p_client_id);
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_record_admin_borrow(uuid, uuid, uuid) FROM PUBLIC;

-- The borrow's audit row is the recorder's: 077's append policy lets a
-- session write an event attributed to its own principal, so without this an
-- application session stamped as an admin could forge a 'claims.admin_borrow'
-- row for a borrow that never happened (the pattern of 207, 208, 255, 396).
DROP POLICY IF EXISTS security_events_admin_borrow_privileged ON public.security_events;
CREATE POLICY security_events_admin_borrow_privileged ON public.security_events
    AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (
        lower(btrim(event_type)) <> 'claims.admin_borrow'
        OR ((SELECT public.epigraph_bypass()) AND created_at = pg_catalog.now())
        OR ((SELECT public.epigraph_definer_bypass()) AND created_at = pg_catalog.now()));

-- -------------------------------------------------------------------
-- 2d. The claims trigger: 389's body; deltas: the `439:` blocks.
-- -------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.epigraph_claims_require_operator_binding()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public, pg_temp AS $$
DECLARE
    v_writer uuid;
    v_inherited boolean := false;
    v_reopen boolean := false;
    v_recorded uuid;
BEGIN
    -- 123 (round 4 DIS-R4-1): A CLAIM NEVER SUPERSEDES ITSELF, on every
    -- session, armed or not. The FIRST statement: the cheap early return
    -- below waves through `SET supersedes = id` on a claim that had none,
    -- which is exactly the first half of the two-statement self-loop. Only a
    -- statement that SETS the self-reference is refused, so a self-loop
    -- written before 123 can still be retired; its re-open is a fresh claim
    -- (`p.id <> NEW.id` in the inherited test below).
    IF NEW.supersedes = NEW.id
       AND (TG_OP = 'INSERT' OR NEW.supersedes IS DISTINCT FROM OLD.supersedes) THEN
        RAISE EXCEPTION 'OPL02: claim % names itself in supersedes; a claim never supersedes '
                        'itself', NEW.id
            USING ERRCODE = 'OPL02',
                  HINT = 'Supersede it with a new claim (the supersede act).';
    END IF;
    IF TG_OP = 'UPDATE' THEN
        -- A re-open is a re-open whatever else the statement changes: an
        -- UPDATE that also re-attributes is checked as an INSERT of NEW too.
        v_reopen := NOT COALESCE(OLD.is_current, true) AND COALESCE(NEW.is_current, true);
    END IF;
    IF TG_OP = 'UPDATE' AND NEW.agent_id IS NOT DISTINCT FROM OLD.agent_id THEN
        -- Only `supersedes` / `is_current` (the trigger's other columns) can
        -- have changed. Cheap OLD/NEW tests first: a retire or an untouched
        -- column returns before any table is read.
        -- 153: a FIRST `supersedes` returns here only while it retires the
        -- row (the dedup and consolidate acts); on a row that stays current
        -- it meets the owner-group check below.
        IF NOT v_reopen
           AND (NEW.supersedes IS NOT DISTINCT FROM OLD.supersedes
                OR (OLD.supersedes IS NULL AND NOT COALESCE(NEW.is_current, true))) THEN
            RETURN NEW;
        END IF;
        -- 123 (round 4 COR-R4-1 / SEC-R4-2): the lineage and re-open relief
        -- is the PRIVILEGED session's alone. 122 returned here for "the
        -- exemption", so an instance-admin principal (an application-session
        -- stamp) re-opened what its own INSERT of the row is refused, and
        -- cleared an inherited successor's lineage. Every application session
        -- now meets the lineage guard below, and its re-open is checked as an
        -- INSERT (with OQ-1 (b) the exemption is this same `epigraph_bypass()`).
        IF NOT public.epigraph_operator_binding_armed() OR public.epigraph_bypass() THEN
            RETURN NEW;
        END IF;
    ELSIF NOT public.epigraph_operator_binding_armed() THEN
        RETURN NEW;
    END IF;
    -- THE LINEAGE GUARD, on every non-privileged UPDATE that changes
    -- `supersedes`, whatever the statement does to `agent_id` (review
    -- COR-MTC-2: guarding only the same-author branch let a custodian clear a
    -- lineage by re-attributing in the same statement).
    IF TG_OP = 'UPDATE' AND NOT public.epigraph_bypass()
       AND NEW.supersedes IS DISTINCT FROM OLD.supersedes AND OLD.supersedes IS NOT NULL
       AND (NEW.supersedes IS NULL OR COALESCE(NEW.is_current, true)) THEN
        RAISE EXCEPTION 'OPL02: claim % records that it supersedes %; an application session '
                        'does not clear, or re-point on a current claim, the lineage of an '
                        'existing claim', NEW.id, OLD.supersedes
            USING ERRCODE = 'OPL02',
                  HINT = 'Supersede the claim instead, or retire it in the same statement '
                         '(the dedup act). A custodial revision is made on the maintenance '
                         'DSN with epigraph-operator custodial-supersede.';
    END IF;
    -- 153: A LINEAGE STAYS IN ITS OWNER GROUP, first door: a non-privileged
    -- UPDATE that sets `supersedes` on a claim that had none, the claim
    -- staying current, names a predecessor owned by the claim's own group.
    -- Otherwise a plain claim written in the writer's group, then pointed at
    -- a claim another group owns, is the INSERT refused below in two
    -- statements. Same author only: a re-attribution is refused just below
    -- with its own text, and a re-open is checked with the INSERT.
    -- `NOT epigraph_bypass()` here is defensive and unreachable: a privileged
    -- same-author UPDATE has returned above, and the same-author term
    -- excludes every other privileged UPDATE. Removing it changes nothing.
    IF TG_OP = 'UPDATE' AND NOT v_reopen AND NOT public.epigraph_bypass()
       AND NEW.agent_id IS NOT DISTINCT FROM OLD.agent_id
       AND OLD.supersedes IS NULL AND NEW.supersedes IS NOT NULL
       AND COALESCE(NEW.is_current, true)
       AND EXISTS (SELECT 1 FROM public.claims p
                    WHERE p.id = NEW.supersedes AND p.id <> NEW.id
                      AND p.owner_group_id IS DISTINCT FROM NEW.owner_group_id) THEN
        RAISE EXCEPTION 'OPL02: claim % names % in supersedes, which another group owns; once '
                        'armed, an application session keeps a current successor in its '
                        'predecessor''s owner group', NEW.id, NEW.supersedes
            USING ERRCODE = 'OPL02',
                  HINT = 'Supersede a claim in its own group (the supersede act inherits the '
                         'group). A custodial revision of a claim another group owns is made '
                         'on the maintenance DSN with epigraph-operator custodial-supersede.';
    END IF;
    IF TG_OP = 'UPDATE' AND NEW.agent_id IS NOT DISTINCT FROM OLD.agent_id
       AND NOT v_reopen THEN
        RETURN NEW;
    END IF;
    -- A RE-OPEN on a non-privileged session (and any re-attribution): checked
    -- below as an INSERT of NEW.
    -- RE-ATTRIBUTION. Every check below reads the NEW author only, so an
    -- UPDATE that changes it would let a writer take over (or hand off) a
    -- claim someone else said, including another human's claim in a group
    -- both humans write. No repository or route changes `claims.agent_id`;
    -- only the exemption (a privileged session: OQ-1 (b)) may, and it is then
    -- checked like an insert below. OPL02, keyed on the
    -- arming: it is attribution, which the valve never relieves.
    IF TG_OP = 'UPDATE' AND NEW.agent_id IS DISTINCT FROM OLD.agent_id
       AND NOT public.epigraph_operator_scope_exempt() THEN
        RAISE EXCEPTION 'OPL02: claim % is attributed to %; an application session does not '
                        're-attribute an existing claim (here to %)', NEW.id, OLD.agent_id,
                        NEW.agent_id
            USING ERRCODE = 'OPL02',
                  HINT = 'Supersede the claim instead: the successor is written, and attributed, '
                         'by the writer. A custodial revision is made on the maintenance DSN '
                         'with epigraph-operator custodial-supersede.';
    END IF;
    v_writer := public.epigraph_principal_id();
    -- NO PRINCIPAL on an application session is an unbound writer, not a
    -- licence to be checked on the author column alone: a route that forgot
    -- to stamp its viewer would otherwise write as whatever bound author its
    -- request body named, into that author's group. Fail closed (OPL01, so
    -- the valve relieves it and nothing else does); with the valve open the
    -- author arm below still applies its OPL02.
    IF v_writer IS NULL AND NOT public.epigraph_bypass()
       AND public.epigraph_operator_binding_enforced() THEN
        RAISE EXCEPTION 'OPL01: this application session carries no authenticated principal, '
                        'so the writer of this claim (attributed to %) is not bound to a human '
                        'operator; once armed, a claim is written only by a bound, stamped '
                        'writer', NEW.agent_id
            USING ERRCODE = 'OPL01',
                  HINT = 'Write on a transaction stamped with the request''s viewer '
                         '(ScopedPool::begin_as). See docs/tenancy.md "Operator binding".';
    END IF;
    -- 389 (backlog 199f9c76): THE CALLER OF A claims:admin BORROW. The MCP
    -- server's `claims:admin` borrow writes on a transaction stamped as the
    -- server's own agent (its write authority over a group the caller does
    -- not write) and names the agent that called in
    -- `epigraph.borrow_actor_id`, transaction-locally, on that transaction
    -- only. When it is set, that agent is the writer every check below binds
    -- (bound, a writer of the owner group, the attribution), in place of the
    -- stamped principal: the borrow lends the server agent's row-level reach,
    -- not its operator binding. Read only on a STAMPED session (the
    -- no-principal refusal above stays keyed on the stamp), and malformed
    -- text fails the cast (22P02), so nothing is written. A transport, like
    -- `epigraph.principal_id`: a session that can set it can set that too.
    IF v_writer IS NOT NULL THEN
        v_writer := COALESCE(NULLIF(current_setting('epigraph.borrow_actor_id', true), '')::uuid,
                             v_writer);
    END IF;
    -- 439 (ownership P5, ruling eeef48e0): A RECORDED claims:admin BORROW.
    -- `epigraph_record_admin_borrow` (maintenance-owned; it re-checked the
    -- caller's live claims:admin grant and that the session principal is the
    -- registered MCP server agent, and audited the borrow) wrote one
    -- `admin_borrow_acts` row on THIS transaction for the predecessor. Its
    -- caller is the writer, in place of the setting and of the stamp, on a
    -- stamped INSERT naming `supersedes` only, and only while the session
    -- principal is still the server agent that recorded it. A record for
    -- another claim or another transaction never matches. Not keyed on the
    -- login: a privileged session reads the same record the same way. The
    -- first branch below then relieves only the recorded caller's
    -- membership test (OPL02), and only for a successor credited to that
    -- caller; its agent scope (AGS01) and role-holder rule (ROL01) stand.
    IF v_writer IS NOT NULL AND TG_OP = 'INSERT' AND NEW.supersedes IS NOT NULL THEN
        SELECT b.caller INTO v_recorded
          FROM public.admin_borrow_acts b
         WHERE b.txid = pg_catalog.txid_current()
           AND b.claim = NEW.supersedes
           AND b.server_agent = public.epigraph_principal_id();
        IF v_recorded IS NOT NULL THEN
            v_writer := v_recorded;
        END IF;
    END IF;
    IF (TG_OP = 'INSERT' OR v_reopen) AND NEW.supersedes IS NOT NULL THEN
        v_inherited :=
            EXISTS (SELECT 1 FROM public.claims p
                     WHERE p.id = NEW.supersedes
                       AND p.id <> NEW.id  -- 123 (DIS-R4-1): never the row's own OLD version
                       AND p.agent_id IS NOT DISTINCT FROM NEW.agent_id
                       AND p.owner_group_id IS NOT DISTINCT FROM NEW.owner_group_id
                       AND NOT COALESCE(p.is_current, true))
            AND NOT EXISTS (SELECT 1 FROM public.claims s
                             WHERE s.supersedes = NEW.supersedes AND s.id <> NEW.id
                               AND COALESCE(s.is_current, true))
            -- 123 (round 4 SEC-R4-1): on a non-privileged session a retired
            -- identity's claim is restated AT MOST ONCE, ever. "No other
            -- CURRENT successor" alone re-admitted a predecessor whose
            -- successor had been retired, so retire-and-restate doubled the
            -- current claims under the identity each round. A privileged
            -- session keeps 122's rule: its custodial revision of a canonical
            -- claim that retired duplicates point at must still work.
            AND (public.epigraph_bypass()
                 OR NOT EXISTS (SELECT 1 FROM public.claims s
                                 WHERE s.supersedes = NEW.supersedes AND s.id <> NEW.id
                                   AND s.agent_id IS NOT DISTINCT FROM NEW.agent_id))
            -- 123 (review SEC-MTC-3): the at-most-once rule bounds BRANCHING;
            -- a RE-OPEN must not resurrect a version of a lineage that is
            -- current elsewhere either. On a non-privileged session a
            -- re-opened claim inherits nothing while ANY other version of its
            -- lineage, an ancestor up its `supersedes` chain or a descendant
            -- down it, is current. Testing only its own successor still let
            -- alternate versions of a chain be re-opened (S1 while S2 is
            -- retired and S3 current), one more current claim under the
            -- retired identity per two versions. Retiring the head and
            -- re-opening its predecessor (the undo) still works. UNION, not
            -- UNION ALL, so a legacy cycle terminates.
            AND (public.epigraph_bypass() OR NOT v_reopen
                 OR NOT EXISTS (
                     WITH RECURSIVE up(id, supersedes, cur) AS (
                         SELECT c.id, c.supersedes, COALESCE(c.is_current, true)
                           FROM public.claims c WHERE c.id = NEW.supersedes
                         UNION
                         SELECT c.id, c.supersedes, COALESCE(c.is_current, true)
                           FROM public.claims c JOIN up ON c.id = up.supersedes),
                     down(id, cur) AS (
                         SELECT c.id, COALESCE(c.is_current, true)
                           FROM public.claims c WHERE c.supersedes = NEW.id
                         UNION
                         SELECT c.id, COALESCE(c.is_current, true)
                           FROM public.claims c JOIN down ON c.supersedes = down.id)
                     SELECT 1 FROM up WHERE up.cur AND up.id <> NEW.id
                     UNION ALL
                     SELECT 1 FROM down WHERE down.cur AND down.id <> NEW.id));
    END IF;
    IF v_writer IS NULL OR v_writer = NEW.agent_id OR public.epigraph_bypass() THEN
        -- THE PLATFORM CORPUS'S EDIT PATH. A PRIVILEGED session (the
        -- maintenance role or a superuser: `epigraph_bypass()`, which no
        -- application session can forge) restating a retired predecessor
        -- carries that predecessor's author whatever its binding: world-owned
        -- legacy rows are authored by retired-linked or unlinked identities by
        -- construction, so the author check would refuse every such supersede.
        -- Nothing else is relieved: a fresh claim, or a posed successor, is
        -- checked on its author as always, and an instance-admin PRINCIPAL
        -- writing as itself is not relieved here (it is a stamp an application
        -- session sets). Its supersede of ANOTHER author's retired-linked claim
        -- takes the ELSE branch: the attribution check's inherited rule.
        IF NOT (v_inherited AND public.epigraph_bypass()) THEN
            PERFORM public.epigraph_require_bound_author(NEW.agent_id);
        END IF;
        -- 439: THE RECORDED ARM. A successor credited to the recorded
        -- borrow's caller keeps the binding above (OPL01: the credited admin
        -- is bound to a human) and every check of 370's writer scope except
        -- its membership test (OPL02): the caller's own declared claim_write
        -- scope in the group (370's AGS01, a no-op disarmed) and, once the
        -- binding is armed, 166's role-holder rule (ROL01), in 370's order.
        -- Only the cross-human membership is relieved: the audited
        -- claims:admin borrow is that authority, and row security still
        -- holds the act to the server agent's writable groups.
        IF v_recorded IS NOT NULL AND v_recorded = NEW.agent_id THEN
            PERFORM public.epigraph_require_agent_scope(NEW.agent_id, NEW.owner_group_id,
                                                        'claim_write');
            IF public.epigraph_operator_binding_armed() THEN
                PERFORM public.epigraph_require_role_holder(NEW.agent_id);
            END IF;
        ELSE
            PERFORM public.epigraph_require_writer_scope(NEW.agent_id, NEW.owner_group_id);
        END IF;
    ELSE
        PERFORM public.epigraph_require_bound_writer(v_writer);
        PERFORM public.epigraph_require_writer_scope(v_writer, NEW.owner_group_id);
        -- 439 (backlog 09c2f9d0): NO INHERITED-SUCCESSOR RELIEF. 185 checked
        -- an INSERT of the inherited shape (a successor restating a retired
        -- predecessor under that predecessor's author and group) on its
        -- WRITER alone. It existed for the supersede act, which credited the
        -- predecessor's author; since ownership P3 the act credits its
        -- writer, so the shape is no act's, and the relief only let a writer
        -- credit another human's agent with a successor. Every writer that
        -- is not the author now meets the attribution check, inherited or
        -- not; 166's ROL01 relief for a RETIRED inherited author stays inside
        -- `epigraph_require_attributable`. A privileged session's custodial
        -- revision takes the first branch and is untouched.
        PERFORM public.epigraph_require_attributable(NEW.agent_id, v_writer, v_inherited);
    END IF;
    -- 153: A LINEAGE STAYS IN ITS OWNER GROUP, second door: a non-privileged
    -- INSERT, or re-open, of a CURRENT claim naming `supersedes` is owned by
    -- its predecessor's group. 074's tenancy arm only fills an UNDECLARED
    -- owner from the predecessor, so a writer could declare its own group and
    -- attach a current successor to a claim it cannot retire, the platform
    -- corpus included. That row squats the predecessor's lineage: the
    -- inherited-author rule above needs "no other current successor", so the
    -- custodial supersede of that claim was then refused (OPL01). The
    -- supersede act declares no owner and inherits it, so it never meets this.
    -- Last, so every refusal above keeps its code and text: this refuses
    -- only what they admit. A retired row (the dedup and consolidate acts'
    -- shape) is not a successor and is not checked.
    IF (TG_OP = 'INSERT' OR v_reopen) AND NOT public.epigraph_bypass()
       AND NEW.supersedes IS NOT NULL AND COALESCE(NEW.is_current, true)
       AND EXISTS (SELECT 1 FROM public.claims p
                    WHERE p.id = NEW.supersedes AND p.id <> NEW.id
                      AND p.owner_group_id IS DISTINCT FROM NEW.owner_group_id) THEN
        RAISE EXCEPTION 'OPL02: claim % names % in supersedes, which another group owns; once '
                        'armed, an application session keeps a current successor in its '
                        'predecessor''s owner group', NEW.id, NEW.supersedes
            USING ERRCODE = 'OPL02',
                  HINT = 'Supersede a claim in its own group (the supersede act inherits the '
                         'group). A custodial revision of a claim another group owns is made '
                         'on the maintenance DSN with epigraph-operator custodial-supersede.';
    END IF;
    RETURN NEW;
END $$;

REVOKE EXECUTE ON FUNCTION public.epigraph_claims_require_operator_binding() FROM PUBLIC;

-- -------------------------------------------------------------------
-- 2e. The deferral definer: 398's body; delta: the `439` arm.
-- -------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.epigraph_record_cascade_deferral(p_cause text, p_agent_id uuid, p_subject uuid, p_object uuid, p_sources uuid[], p_oauth jsonb, p_reason text)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $$
DECLARE
    -- session_user, not current_user: inside this frame current_user is the
    -- owner (epigraph_maintenance).
    v_priv boolean := public.epigraph_bypass()
        OR COALESCE((SELECT r.rolsuper OR r.rolbypassrls FROM pg_catalog.pg_roles r
                      WHERE r.rolname = session_user), false);
    v_principal uuid := public.epigraph_principal_id();
    v_sources uuid[] := COALESCE(p_sources, ARRAY[]::uuid[]);
    v_agent uuid;
    v_ok boolean;
    v_oauth jsonb;
    v_status text;
    v_trigger jsonb;
    v_id uuid := gen_random_uuid();
BEGIN
    IF p_cause IS NULL OR p_cause NOT IN ('supersede', 'dedup', 'consolidate', 'match_retire',
                                          'edge_retract', 'retraction') THEN
        RAISE EXCEPTION 'CX01: unknown cascade cause %; no deferral was recorded', p_cause
            USING ERRCODE = '22023';
    END IF;
    IF p_subject IS NULL
       OR (p_cause IN ('supersede', 'dedup', 'retraction')) <> (p_object IS NOT NULL)
       OR (p_cause = 'edge_retract'
           AND (p_object IS NOT NULL OR cardinality(v_sources) > 0))
       OR (p_cause <> 'edge_retract'
           AND (p_cause = 'consolidate') <> (cardinality(v_sources) > 0)) THEN
        RAISE EXCEPTION 'CX01: a % deferral names a subject%; no deferral was recorded', p_cause,
            CASE p_cause WHEN 'supersede' THEN ' and an object, and no sources'
                         WHEN 'dedup' THEN ' and an object, and no sources'
                         WHEN 'retraction' THEN ' and an object, and no sources'
                         WHEN 'consolidate' THEN ' and its sources, and no object'
                         WHEN 'edge_retract' THEN
                             ', and no object or sources (the database derives them)'
                         ELSE ', and no object or sources' END
            USING ERRCODE = '22023';
    END IF;

    IF v_priv THEN
        v_agent := COALESCE(p_agent_id, v_principal);
    ELSIF v_principal IS NOT NULL AND p_cause IN ('supersede', 'dedup', 'retraction')
          AND EXISTS (SELECT 1 FROM public.admin_borrow_acts b
                       WHERE b.txid = pg_catalog.txid_current()
                         AND b.claim = p_subject
                         AND b.caller = p_agent_id
                         AND b.server_agent = v_principal) THEN
        -- 439 (ownership P5): THE RECORDED CALLER. On a `claims:admin` borrow
        -- the session principal is the MCP server's agent, which lends its
        -- stamp; the act is the calling admin's. The record of THIS
        -- transaction, this subject and this principal names that admin, so
        -- the deferral may too. The self-settable `epigraph.borrow_actor_id`
        -- is never read here: without the record, naming anyone but the
        -- session principal is CX02, as before.
        v_agent := p_agent_id;
    ELSIF v_principal IS NULL OR p_agent_id IS DISTINCT FROM v_principal THEN
        RAISE EXCEPTION 'CX02: a deferral is attributed to the session principal, and this '
            'session''s principal (%) is not the one named (%); no deferral was recorded',
            v_principal, p_agent_id
            USING ERRCODE = '42501';
    ELSE
        v_agent := v_principal;
    END IF;

    IF p_cause = 'supersede' THEN
        v_ok := EXISTS (SELECT 1 FROM public.claims o JOIN public.claims n ON n.id = p_object
                         WHERE o.id = p_subject AND NOT COALESCE(o.is_current, true)
                           AND n.supersedes = o.id)
            AND (v_priv OR (public.epigraph_session_writes_node(p_subject, 'claim')
                            AND public.epigraph_session_writes_node(p_object, 'claim')));
    ELSIF p_cause = 'dedup' THEN
        v_ok := EXISTS (SELECT 1 FROM public.claims d
                         WHERE d.id = p_subject AND d.supersedes = p_object
                           AND NOT COALESCE(d.is_current, true))
            AND (v_priv OR (public.epigraph_session_writes_node(p_subject, 'claim')
                            AND EXISTS (SELECT 1 FROM public.claims k
                                         WHERE k.id = p_object
                                           AND (k.visibility::text = 'public'
                                                OR public.epigraph_session_writes_node(k.id, 'claim')))));
    ELSIF p_cause = 'consolidate' THEN
        v_ok := (SELECT count(DISTINCT s) FROM unnest(v_sources) s) = cardinality(v_sources)
            AND (SELECT count(*) FROM public.claims s
                  WHERE s.id = ANY (v_sources) AND s.supersedes = p_subject
                    AND NOT COALESCE(s.is_current, true)) = cardinality(v_sources)
            AND (v_priv OR NOT EXISTS (
                    SELECT 1 FROM unnest(v_sources) s
                     WHERE NOT public.epigraph_session_writes_node(s, 'claim')));
    ELSIF p_cause = 'edge_retract' THEN
        -- The edge is out of force (a retract, or a row the act closed before
        -- deleting it: `withdraw_edge_bbas_conn` sets `valid_to = now()` first),
        -- so no deferral names an edge in force.
        v_ok := EXISTS (SELECT 1 FROM public.edges e
                         WHERE e.id = p_subject
                           AND e.valid_to <= now()
                           AND (v_priv
                                OR e.owner_group_id = ANY (public.epigraph_writable_groups())
                                OR e.co_owner_group_id = ANY (public.epigraph_writable_groups())))
            -- 267: the edge carries a BBA keyed on its slot (any writer's,
            -- retracted or live; this frame reads past row security).
            AND EXISTS (SELECT 1 FROM public.mass_functions m
                         WHERE m.slot_kind = 'edge' AND m.slot_id = p_subject);
        -- The sources are STATE, never the caller's word: the claims of the
        -- session's OWN BBA rows keyed on the edge (the rows the act deletes
        -- right after this call). A caller naming another writer's claims
        -- would otherwise make the privileged replay rewrite or clear their
        -- belief caches.
        IF COALESCE(v_ok, false) THEN
            v_sources := ARRAY(SELECT DISTINCT m.claim_id FROM public.mass_functions m
                                WHERE m.slot_kind = 'edge' AND m.slot_id = p_subject
                                  AND m.owner_group_id
                                      = ANY (public.epigraph_writable_groups())
                                ORDER BY m.claim_id);
        END IF;
    ELSIF p_cause = 'retraction' THEN
        -- 398: the TYPED RECORD, never the `retracted_by` edge (any writer of
        -- the claim may write an edge): the subject is retired as a
        -- retraction pointing at the object, and the session writes it.
        v_ok := EXISTS (SELECT 1 FROM public.claims r
                         WHERE r.id = p_subject AND NOT COALESCE(r.is_current, true)
                           AND r.retired_kind = 'retraction'
                           AND r.retired_into = p_object)
            AND (v_priv OR public.epigraph_session_writes_node(p_subject, 'claim'));
    ELSE
        SELECT mc.status INTO v_status FROM public.match_candidates mc WHERE mc.id = p_subject;
        v_ok := v_status IS NOT NULL;
    END IF;
    IF NOT COALESCE(v_ok, false) THEN
        RAISE EXCEPTION 'CX03: the % act on % is not recorded as one this session made; a '
            'deferral names only a committed act of its own session; no deferral was recorded',
            p_cause, p_subject
            USING ERRCODE = '42501';
    END IF;

    IF p_oauth IS NULL OR jsonb_typeof(p_oauth) = 'null' THEN
        v_oauth := 'null'::jsonb;
    ELSIF jsonb_typeof(p_oauth) <> 'object'
          OR EXISTS (SELECT 1 FROM jsonb_object_keys(p_oauth) k
                      WHERE k NOT IN ('client_id', 'owner_id', 'agent_id')) THEN
        RAISE EXCEPTION 'CX01: the OAuth principal must be an object of client_id, owner_id and '
            'agent_id; no deferral was recorded'
            USING ERRCODE = '22023';
    ELSE
        v_oauth := jsonb_build_object('client_id', (p_oauth->>'client_id')::uuid,
                                      'owner_id',  (p_oauth->>'owner_id')::uuid,
                                      'agent_id',  (p_oauth->>'agent_id')::uuid);
    END IF;

    v_trigger := jsonb_build_object('agent_id', v_agent, 'oauth', v_oauth,
                                    'subject_id', p_subject, 'object_id', p_object);
    IF p_cause = 'consolidate'
       OR (p_cause = 'edge_retract' AND cardinality(v_sources) > 0) THEN
        v_trigger := v_trigger || jsonb_build_object('sources', to_jsonb(v_sources));
    ELSIF p_cause = 'match_retire' THEN
        v_trigger := v_trigger || jsonb_build_object('candidate_status', v_status);
    END IF;
    INSERT INTO public.security_events (id, event_type, agent_id, success, details)
    VALUES (v_id, 'cascade.deferred', v_agent, false,
            jsonb_build_object('cause', p_cause, 'trigger', v_trigger, 'migration', 117,
                               'reason', p_reason, 'session_user', session_user::text,
                               'recorded_by', 'epigraph_record_cascade_deferral'));
    RETURN v_id;
END $$;

REVOKE EXECUTE ON FUNCTION public.epigraph_record_cascade_deferral(
    text, uuid, uuid, uuid, uuid[], jsonb, text) FROM PUBLIC;

-- ===================================================================
-- OWNERSHIP AND GRANTS, guarded as every such block since 060 is. 077's
-- default privileges hand the application role DML on a new table: taken
-- back here, all of it.
-- ===================================================================
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_record_admin_borrow(uuid, uuid, uuid) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_claims_require_operator_binding() '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_record_cascade_deferral('
                'text, uuid, uuid, uuid, uuid[], jsonb, text) OWNER TO epigraph_maintenance';
        -- The recorder, the claims trigger and the deferral definer run as
        -- this role.
        EXECUTE 'GRANT SELECT, INSERT ON public.admin_borrow_acts TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 439 recorder is '
                     'owned by the migrating role.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'REVOKE ALL ON public.admin_borrow_acts FROM epigraph_app';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_record_admin_borrow(uuid, uuid, uuid) '
                'TO epigraph_app';
    END IF;
END $$;
