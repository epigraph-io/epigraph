-- Migration 389: a supersession on the MCP server's `claims:admin` borrow is
-- bound on the CALLER, not on the server agent whose stamp it borrows
-- (backlog 199f9c76).
--
-- ===================================================================
-- 1. WHY
--
-- `supersede_claim` admits a `claims:admin` caller on a claim whose owning
-- group it does not write by BORROWING the server's own agent: the act runs
-- on a transaction stamped as that agent, whose write authority over the
-- group is what row security sees (`begin_claim_act` in
-- crates/epigraph-mcp/src/tools/supersede.rs). The caller is recorded only
-- on the successor's `AUTHORED` act edge. 185's claims trigger binds the
-- writer it reads from the session principal, so on the borrow it checked
-- the SERVER AGENT's operator binding and scope, never the caller's: a
-- `claims:admin` caller bound to no human (OPL01), or whose human does not
-- write the group (OPL02), superseded there as long as the server agent's
-- binding passed. The database could not bind the caller, whose identity it
-- never saw.
--
-- ===================================================================
-- 2. THE RULE
--
-- The borrow names its caller in a transaction-local setting,
-- `epigraph.borrow_actor_id`, on the borrowed transaction (set by
-- `epigraph_db::stamp_borrow_actor`, called only on that path). When the
-- setting is present on a stamped session, the claims trigger binds THAT
-- agent as the writer, in place of the principal: bound (`OPL01`), a writer
-- of the owner group through its own human (`OPL02`), and attributed as
-- before. Nothing else changes:
--
-- * row security still evaluates the stamp (the server agent's writable
--   groups), so the borrow still needs the server agent to write the group;
--   the stamp's own operator binding is NOT what decides (in place of, not
--   in addition to: an unbound stamp borrowed by an in-scope caller lands);
-- * with no setting, the trigger is 185's, byte for byte in behaviour;
-- * the no-principal refusal (`OPL01`) stays keyed on the stamp: the setting
--   never stands in for a missing principal;
-- * a privileged session keeps its relief (it takes the first branch
--   whatever the writer is);
-- * malformed text in the setting fails the `uuid` cast (`22P02`), so the
--   write is refused and nothing commits.
--
-- The setting is a transport, like `epigraph.principal_id`, not an authority
-- boundary: a session that can set it can set the principal too, and it can
-- only change WHICH agent the binding checks.
--
-- NOT CHANGED: the exemption inside `epigraph_require_writer_scope`
-- (`epigraph_operator_scope_exempt()`, which since 123 is
-- `epigraph_bypass()`: `session_user` a member of `epigraph_maintenance`)
-- reads the SESSION, never an agent, so it is the same on and off the
-- borrow and a borrowing caller inherits no exemption from the stamp.
-- Every code and message.
--
-- ===================================================================
-- 3. MECHANICS AND UNDO
--
-- One `CREATE OR REPLACE` of 185's `epigraph_claims_require_operator_binding()`
-- (signature unchanged, so 122's trigger is untouched): 185's body with the
-- one delta marked `389:`. A precondition refuses to run over any other body
-- (md5 of 185's `prosrc`). A later migration that re-bodies this function
-- starts from this body. Owner re-asserted below; the function stays
-- registered at 122 in `tenancy_backfill.rs`. Applying this file changes no
-- write while the database is unarmed, nor any write on a transaction that
-- does not set the setting.
--
-- `docs/runbooks/389-undo.sql` restores 185's body. Run it BEFORE
-- `185-undo.sql`.

SET LOCAL lock_timeout = '3s';

-- -------------------------------------------------------------------
-- Precondition: the function still carries the body this file re-states
-- (185's). CREATE OR REPLACE replaces a body whole, so applying this over any
-- other body would silently drop that body's arm. Refuse instead. The md5 is
-- of `prosrc`, the exact text between 185's dollar quotes.
-- -------------------------------------------------------------------
DO $$
DECLARE
    v_found text;
BEGIN
    SELECT md5(p.prosrc) INTO v_found FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_claims_require_operator_binding()');
    IF v_found IS DISTINCT FROM 'd020b941751e59019c46a284e6ff6d98' THEN
        RAISE EXCEPTION '389: public.epigraph_claims_require_operator_binding() is not the body '
                        '389 re-states (185''s, md5 d020b941751e59019c46a284e6ff6d98); found '
                        'md5 %. Another migration re-bodied it, or 185 is not applied; nothing '
                        'was changed', COALESCE(v_found, '(absent)')
            USING ERRCODE = '55000',
                  HINT = 'Apply a reconciling migration that re-states the trigger body with '
                         'every delta instead of this one.';
    END IF;
END $$;

-- 185's claims trigger body; delta: the `389:` block.
CREATE OR REPLACE FUNCTION public.epigraph_claims_require_operator_binding()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public, pg_temp AS $$
DECLARE
    v_writer uuid;
    v_inherited boolean := false;
    v_reopen boolean := false;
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
        PERFORM public.epigraph_require_writer_scope(NEW.agent_id, NEW.owner_group_id);
    ELSE
        PERFORM public.epigraph_require_bound_writer(v_writer);
        PERFORM public.epigraph_require_writer_scope(v_writer, NEW.owner_group_id);
        -- 185 (ruling R-85, backlog 1a54283d): THE ACTOR, NOT THE INHERITED
        -- AUTHOR. The supersede act's INSERT (`v_inherited`, the shape only
        -- `supersede_act_conn` writes, which also records the writer as the
        -- successor's act edge) is checked on its WRITER alone, just above:
        -- bound, and a writer of the owner group. The author it restates is
        -- inherited, not chosen, so it is no longer attributed to the writer's
        -- human: an unbound legacy author (was OPL01) or another human's agent
        -- (was OPL02) no longer refuses a bound writer of the group. 166's
        -- ROL01 on that author is kept as `epigraph_require_attributable`
        -- applied it (relieved for a RETIRED identity only). A RE-OPEN of an
        -- inherited successor is not the act and writes no act edge: it keeps
        -- the attribution check, as does every fresh claim.
        IF TG_OP = 'INSERT' AND v_inherited THEN
            IF NOT public.epigraph_agent_is_retired(NEW.agent_id) THEN
                PERFORM public.epigraph_require_role_holder(NEW.agent_id);
            END IF;
        ELSE
            PERFORM public.epigraph_require_attributable(NEW.agent_id, v_writer, v_inherited);
        END IF;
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

-- Ownership, guarded as every such block since 060 is. CREATE OR REPLACE keeps
-- the owner and ACL; the owner is re-asserted literally (tenancy_backfill.rs's
-- static re-own scan reads these statements). The function stays registered
-- at 122.
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_claims_require_operator_binding() '
                'OWNER TO epigraph_maintenance';
    END IF;
END $$;
