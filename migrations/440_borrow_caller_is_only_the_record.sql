-- Migration 440: the caller of a `claims:admin` borrow is read ONLY from the
-- record 439's definer writes; no function reads a session setting for it
-- (ownership P5, second half; backlog 96c04e99, 5fb527c4 and the borrow half
-- of 29e5a7dc; ruling eeef48e0: a borrow credits the calling admin).
--
-- ===================================================================
-- 1. WHY
-- ===================================================================
--
-- Since 389 the MCP server's borrow named its caller in the transaction-local
-- setting `epigraph.borrow_actor_id`. Any holder of the application DSN can
-- set a custom setting, so its value proves nothing. Two functions read it:
--   * the claims trigger (389, re-stated by 439) bound the agent it named as
--     the writer, so a session stamped as one agent wrote a successor credited
--     to any agent whose human writes the group, with nothing recorded;
--   * the retirement record guard (398) stamped that agent into
--     `claims.retired_by`.
-- And arm (e) of the `AUTHORED` source guard (432) admits a supersession's
-- act edge from `retired_by`. So a session could set the setting to an agent V
-- around its retiring UPDATE, clear it, insert the successor as itself and
-- write the act edge from V: V was credited with a supersession it never made
-- (432's header, KNOWN LIMIT).
--
-- 439 records every borrow: `epigraph_record_admin_borrow` (maintenance-owned)
-- checks that the session principal is the registered 'mcp-server' agent and
-- that the caller's client is a live `claims:admin` grant, audits the borrow,
-- and writes one `admin_borrow_acts` row for (transaction, claim). This
-- migration has all three functions read that row and nothing else.
--
-- ===================================================================
-- 2. WHAT CHANGES
-- ===================================================================
--
-- 2a. THE READER. `epigraph_admin_borrow_caller(p_claim) RETURNS uuid`,
--     maintenance-owned SECURITY DEFINER on `pg_catalog, pg_temp`, EXECUTE to
--     `epigraph_app`, revoked from PUBLIC. The application role holds no
--     privilege on `admin_borrow_acts`, and the guards of 398 and 391 are
--     SECURITY INVOKER (they judge what the CALLER can see), so they reach the
--     record through this one lookup. It is the claims trigger's own predicate
--     (439): the row of THIS transaction, THIS claim and THIS session
--     principal as the server agent; NULL otherwise. It discloses only what the
--     same transaction recorded under the same principal.
--
-- 2b. `epigraph_claims_require_operator_binding()` (439's body): the block that
--     read the setting is removed. The writer is the session principal, or the
--     recorded caller (439's arm, unchanged). A borrow that is not recorded is
--     the server agent writing as itself, and a successor it credits to anyone
--     else meets the author checks (OPL01, OPL02) as from any other writer.
--
-- 2c. `epigraph_claims_retirement_record_guard()` (398's body): `retired_by`
--     is the recorded caller for the claim being retired, else the session
--     principal. The FA04 check and the privileged early return are unchanged.
--
-- 2d. `epigraph_edges_authored_source_guard()` (432's body): arm (e) keeps
--     432's test (the edge is from the predecessor's retirer, recorded in this
--     transaction) and adds that the same agent is the recorded caller of the
--     borrow the session is in now, else its principal. Without the second
--     test a session could retire on a recorded borrow, re-stamp itself, and
--     hang the recorded caller's act edge on another agent's successor.
--
-- None of the three is keyed on the database login beyond what its
-- predecessor already did (398 and 391 do not judge a privileged session,
-- whose statements supply the record themselves: the application's retiring
-- statements read the same reader there).
--
-- Unchanged: every trigger, code, SQLSTATE and message; every other branch.
--
-- WHAT THIS DOES NOT CLAIM. The session PRINCIPAL is itself a setting the
-- application DSN's holder stamps. A holder that stamps the registered server
-- agent can call the recorder, but only for a caller and client holding a live
-- `claims:admin` grant, and each call writes an audit row. That is 439's
-- boundary, not changed here.
--
-- ===================================================================
-- 3. PRECONDITIONS, DEPLOY ORDER AND UNDO
-- ===================================================================
--
-- Refuses (55000, nothing changed) unless the three functions carry 439's,
-- 398's and 432's bodies (md5 of `prosrc` fd2cf2d66fc80c82bad7c9e881c67c65,
-- 649d78efd1aab31af59f2369e75f753a and 411aa3196f72ea6ba991de0db94ea8c2).
-- A later migration that re-bodies one starts from the body here
-- (fee74ff3aaf9d12add3fd7eaf663fc0f, b3b142bc66326542d82afe69bfa8044c,
-- 10d24e6066f6174a35a42ce8296c54af).
--
-- DEPLOY ORDER:
--   1. 439 is applied, the MCP server agent is registered, and the binary that
--      RECORDS every borrow is live. An older binary only sets the setting: on
--      this migration its borrows are the server agent writing as itself, so a
--      borrowed supersede is refused and a borrowed retraction or dedup
--      records the server agent as the retirer.
--   2. Apply this migration. The binary of step 1 keeps working: it still sets
--      the setting, which nothing reads, and it records the borrow.
--   3. Check that `epigraph_admin_borrow_caller(uuid)` is owned by
--      `epigraph_maintenance` (`epigraph-tenancy-backfill verify` reports it).
--      Under an owner that is no member of it the reader finds no row: a
--      borrowed supersede is refused AUT02, but a borrowed retraction or dedup
--      SILENTLY records the server agent.
--   4. Deploy the binary that calls the reader. Before step 2 that binary
--      fails every retirement (42883, nothing written).
--
-- `docs/runbooks/440-undo.sql` restores the three bodies and drops the reader.
-- Roll the step 4 binary back FIRST. No rows, tables, triggers or policies
-- change here.
-- **Applied to throwaway databases only, NOT to any deployed database.**
SET LOCAL lock_timeout = '3s';

-- -------------------------------------------------------------------
-- Preconditions. The md5s are of `prosrc`, read from a database migrated
-- through 439.
-- -------------------------------------------------------------------
DO $$
DECLARE
    v_found text;
BEGIN
    SELECT md5(p.prosrc) INTO v_found FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_claims_require_operator_binding()');
    IF v_found IS DISTINCT FROM 'fd2cf2d66fc80c82bad7c9e881c67c65' THEN
        RAISE EXCEPTION '440: public.epigraph_claims_require_operator_binding() is not the body '
                        '440 re-states (439''s, md5 fd2cf2d66fc80c82bad7c9e881c67c65); found md5 %. '
                        'Another migration re-bodied it, or 439 is not applied; nothing was '
                        'changed', COALESCE(v_found, '(absent)')
            USING ERRCODE = '55000',
                  HINT = 'Apply a reconciling migration that re-states the body with every '
                         'delta instead of this one.';
    END IF;
    SELECT md5(p.prosrc) INTO v_found FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_claims_retirement_record_guard()');
    IF v_found IS DISTINCT FROM '649d78efd1aab31af59f2369e75f753a' THEN
        RAISE EXCEPTION '440: public.epigraph_claims_retirement_record_guard() is not the body '
                        '440 re-states (398''s, md5 649d78efd1aab31af59f2369e75f753a); found md5 %. '
                        'Another migration re-bodied it, or 398 is not applied; nothing was '
                        'changed', COALESCE(v_found, '(absent)')
            USING ERRCODE = '55000',
                  HINT = 'Apply a reconciling migration that re-states the body with every '
                         'delta instead of this one.';
    END IF;
    SELECT md5(p.prosrc) INTO v_found FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_edges_authored_source_guard()');
    IF v_found IS DISTINCT FROM '411aa3196f72ea6ba991de0db94ea8c2' THEN
        RAISE EXCEPTION '440: public.epigraph_edges_authored_source_guard() is not the body '
                        '440 re-states (432''s, md5 411aa3196f72ea6ba991de0db94ea8c2); found md5 %. '
                        'Another migration re-bodied it, or 432 is not applied; nothing was '
                        'changed', COALESCE(v_found, '(absent)')
            USING ERRCODE = '55000',
                  HINT = 'Apply a reconciling migration that re-states the body with every '
                         'delta instead of this one.';
    END IF;
END $$;

-- -------------------------------------------------------------------
-- 2a. The reader of the record.
-- -------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.epigraph_admin_borrow_caller(p_claim uuid)
RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT b.caller
      FROM public.admin_borrow_acts b
     WHERE b.txid = pg_catalog.txid_current()
       AND b.claim = p_claim
       AND b.server_agent = public.epigraph_principal_id()
$$;
REVOKE ALL ON FUNCTION public.epigraph_admin_borrow_caller(uuid) FROM PUBLIC;
COMMENT ON FUNCTION public.epigraph_admin_borrow_caller(uuid) IS
    'Migration 440 (backlog 96c04e99): the caller of the claims:admin borrow of this claim that '
    'epigraph_record_admin_borrow recorded in THIS transaction under THIS session principal, or '
    'NULL. The only source of a borrow''s caller for claims.retired_by and the supersede act edge.';

-- -------------------------------------------------------------------
-- 2b. The claims trigger: 439's body; delta: the `440` block.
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
    -- 440 (backlog 96c04e99): the writer is the session principal, or the
    -- caller of the borrow recorded just below. No other session value names it:
    -- the setting 389 read here is gone, because any session could set it.
    -- 439 (ownership P5, ruling eeef48e0): A RECORDED claims:admin BORROW.
    -- `epigraph_record_admin_borrow` (maintenance-owned; it re-checked the
    -- caller's live claims:admin grant and that the session principal is the
    -- registered MCP server agent, and audited the borrow) wrote one
    -- `admin_borrow_acts` row on THIS transaction for the predecessor. Its
    -- caller is the writer, in place of the stamp, on a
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

-- -------------------------------------------------------------------
-- 2c. The retirement record guard: 398's body; delta: the `440` block.
-- -------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.epigraph_claims_retirement_record_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    v_actor uuid;
BEGIN
    IF public.epigraph_session_is_privileged_writer() THEN
        RETURN NEW;
    END IF;
    -- Who and when are the database's word. 440: on a claims:admin borrow the
    -- caller is the one 439's definer RECORDED for this claim, in this
    -- transaction, under this principal; otherwise it is the principal.
    IF NEW.retired_kind IS NULL THEN
        NEW.retired_by := NULL;
        NEW.retired_at := NULL;
    ELSE
        v_actor := COALESCE(public.epigraph_admin_borrow_caller(NEW.id),
                            public.epigraph_principal_id());
        NEW.retired_by := v_actor;
        NEW.retired_at := now();
    END IF;
    -- Read as the invoker: a claim the session cannot read is refused like a
    -- private one, and the message names nothing the session could not see.
    IF NEW.retired_into IS NOT NULL
       AND (TG_OP = 'INSERT' OR NEW.retired_into IS DISTINCT FROM OLD.retired_into)
       AND NOT EXISTS (SELECT 1 FROM public.claims k
                        WHERE k.id = NEW.retired_into
                          AND (k.visibility::text = 'public'
                               OR public.epigraph_session_writes_node(k.id, 'claim'))) THEN
        RAISE EXCEPTION 'FA04: claim % may not name % as the claim it was retired into: it is '
            'not public and this session cannot write it; nothing was written',
            NEW.id, NEW.retired_into
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END $$;

-- -------------------------------------------------------------------
-- 2d. The AUTHORED source guard: 432's body; delta: arm (e)'s last test.
-- -------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.epigraph_edges_authored_source_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_principal uuid;
    v_author uuid;
    v_supersedes uuid;
    v_current boolean;
    v_created timestamptz;
BEGIN
    -- (a) a privileged session, or a maintenance-owned definer frame.
    IF public.epigraph_bypass() OR public.epigraph_definer_bypass() THEN
        RETURN NEW;
    END IF;
    v_principal := public.epigraph_principal_id();
    IF NEW.source_type = 'agent' THEN
        -- (b) the writer itself, by an edge that is no act edge.
        IF NEW.source_id = v_principal
           -- 432: an act edge is judged by arm (e) alone.
           AND NOT COALESCE(NEW.properties ? 'supersede_act', false) THEN
            RETURN NEW;
        END IF;
        -- (c) an agent the writer operates through a live binding, by an
        -- edge that is no act edge.
        IF v_principal IS NOT NULL
           AND public.epigraph_human_of(NEW.source_id, true) = v_principal
           -- 432: an act edge is judged by arm (e) alone.
           AND NOT COALESCE(NEW.properties ? 'supersede_act', false) THEN
            RETURN NEW;
        END IF;
        IF NEW.target_type = 'claim' THEN
            -- Read as the caller: a claim it cannot see is not found.
            SELECT c.agent_id, c.supersedes, COALESCE(c.is_current, true), c.created_at
              INTO v_author, v_supersedes, v_current, v_created
              FROM public.claims c
             WHERE c.id = NEW.target_id;
            IF FOUND THEN
                -- (d) the claim's own recorded author, on a claim that is no
                -- successor, by an edge that is no act edge.
                IF v_author = NEW.source_id AND v_supersedes IS NULL
                   AND NOT COALESCE(NEW.properties ? 'supersede_act', false) THEN
                    RETURN NEW;
                END IF;
                -- (e) a `supersede_claim` act edge, onto the current
                -- successor this transaction inserted, naming a retired
                -- predecessor this transaction updated, FROM the agent the
                -- database recorded as retiring it in this transaction
                -- (398's `retired_by`, stamped with `retired_at = now()`).
                IF COALESCE(NEW.properties ->> 'supersede_act' = 'supersede_claim', false)
                   AND v_principal IS NOT NULL
                   AND v_supersedes IS NOT NULL AND v_current
                   AND v_created = pg_catalog.now()
                   AND EXISTS (SELECT 1 FROM public.claims p
                                WHERE p.id = v_supersedes
                                  AND NOT COALESCE(p.is_current, true)
                                  AND p.updated_at = pg_catalog.now()
                                  -- 432: the act edge is from the recorded retirer.
                                  AND p.retired_at = pg_catalog.now()
                                  AND p.retired_by = NEW.source_id)
                   -- 440: and the borrow this session is in now, or with none
                   -- the principal, names that same agent. NULL admits nothing.
                   AND NEW.source_id = COALESCE(
                           public.epigraph_admin_borrow_caller(v_supersedes), v_principal) THEN
                    RETURN NEW;
                END IF;
            END IF;
        END IF;
    END IF;
    RAISE EXCEPTION 'AUT02: an AUTHORED edge records who wrote or restated a claim, so an '
                    'application session writes it only from the agent it writes as (%), an '
                    'agent that agent operates through a live binding, the claim''s own '
                    'recorded author, or a supersession''s actor in the act that wrote the '
                    'successor; this one is from % % and nothing was written',
                    COALESCE(v_principal::text, 'no principal'), NEW.source_type, NEW.source_id
        USING ERRCODE = '42501',
              HINT = 'AUTHORED is written by the act that creates or restates the claim '
                     '(submit_claim, POST /api/v1/claims, a workflow write, supersede_claim), '
                     'never by a generic edge writer.';
END $$;
REVOKE ALL ON FUNCTION public.epigraph_edges_authored_source_guard() FROM PUBLIC;
COMMENT ON FUNCTION public.epigraph_edges_authored_source_guard() IS
    'Migration 391 (backlog 5fb527c4), act edges tightened by 432 and 440 (backlog 29e5a7dc): an '
    'application session inserts or re-points an AUTHORED edge only from its principal, an '
    'agent it operates, or the target claim''s own author (none of them an act edge), or as a '
    'supersession''s act edge from the predecessor''s retirer recorded in this transaction, who '
    'is the recorded caller of the borrow the session is in, else its principal; AUT02 (42501) '
    'otherwise. See the migration headers.';

-- ===================================================================
-- OWNERSHIP AND GRANTS, guarded as every such block since 060 is. The two
-- guards stay SECURITY INVOKER and are not re-owned (369's shape).
-- ===================================================================
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_admin_borrow_caller(uuid) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_claims_require_operator_binding() '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 440 reader is '
                     'owned by the migrating role.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_admin_borrow_caller(uuid) '
                'TO epigraph_app';
    END IF;
END $$;
