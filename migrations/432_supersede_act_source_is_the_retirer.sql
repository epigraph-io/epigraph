-- 432: a supersession's act edge is FROM the predecessor's recorded retirer
-- (backlog 29e5a7dc, the REMAINING of 5fb527c4).
--
-- ===================================================================
-- 1. WHY
-- ===================================================================
--
-- Migration 391's `epigraph_edges_authored_source_guard()` admits an
-- agent-sourced `AUTHORED` edge on an application session through arm (e),
-- a supersession's act edge (`properties->>'supersede_act' =
-- 'supersede_claim'`) onto the current successor this transaction inserted,
-- naming a retired predecessor this transaction updated. It never compared
-- the edge's SOURCE: on the MCP `claims:admin` borrow the transaction is
-- stamped with the server's agent while the act records the calling admin,
-- and 391 had no way to see that caller. So a principal that supersedes a
-- claim it writes could, by raw SQL in that same transaction (399's
-- declaration is a self-settable setting), add a second act edge from ANY
-- agent, crediting it with a restatement it never wrote. Arms (b) (the
-- principal itself) and (c) (an agent it operates) also admitted an
-- act-marked edge before arm (e) was reached, whatever the act: the stamped
-- server on the borrow, or any group writer onto another agent's successor in
-- a later transaction, could credit itself (or its agent) with the act.
--
-- The database now records who retired the predecessor. Migration 398's
-- `epigraph_claims_retirement_record_guard()` stamps `retired_by` (and
-- `retired_at = now()`) on every application-session write of the typed
-- retirement record, whatever the statement supplied: the borrow's caller
-- (`epigraph.borrow_actor_id`, set only by `epigraph_db::stamp_borrow_actor`,
-- as 389's claims trigger reads it) on a stamped session, else the principal.
-- The supersede act (`ClaimRepository::supersede_act_conn`) writes
-- `retired_kind = 'revision'` on the predecessor in its retiring statement,
-- so the act's actor IS that recorded retirer on every application path: the
-- caller's own stamp (MCP, REST, the external-identity import) and the MCP
-- borrow, which names its caller before it acts.
--
-- ===================================================================
-- 2. WHAT CHANGES
-- ===================================================================
--
-- One `CREATE OR REPLACE` of 391's function (signature unchanged, so both of
-- 391's triggers, `edges_authored_source_guard` and
-- `edges_authored_source_guard_update`, are untouched and keep firing it):
-- 391's body with two deltas, each marked `432:`.
--
-- (1) Arms (b) and (c) no longer admit an act-marked edge (`properties ?
-- 'supersede_act'`), as arm (d) already did not: on an application session an
-- act edge is admitted by arm (e) or refused. Every other `AUTHORED` edge they
-- admitted, they still admit.
--
-- (2) Arm (e) additionally requires
-- that the predecessor's typed retirement record was written in THIS
-- transaction (`p.retired_at = now()`) and names the edge's source as the
-- retirer (`p.retired_by = NEW.source_id`). A NULL `retired_by` (a
-- predecessor retired by a statement that wrote no typed record) matches
-- nothing, so such an act edge falls through to the refusal. Requiring this
-- transaction's record, not only its retirer, refuses a second successor of
-- a claim retired earlier: there `retired_by` names the EARLIER act's actor,
-- who restated nothing now.
--
-- Every other arm, the AUT02 text and SQLSTATE (42501), the shape (plpgsql,
-- SECURITY INVOKER, `pg_catalog, pg_temp`, EXECUTE revoked from PUBLIC, not
-- re-owned: 369's shape) and the read of the predecessor as the caller (row
-- security applies) are 391's. Arm (a) still admits a privileged session, so
-- the custodial supersede on the maintenance DSN is unaffected.
--
-- A later migration that re-bodies this function starts from THIS body; the
-- precondition below refuses to run over any other one.
--
-- KNOWN LIMIT (open; not closed here): `retired_by` is only as trustworthy
-- as the borrow setting 398 reads. `epigraph.borrow_actor_id` is a custom
-- setting that any holder of the application DSN can set (pool.rs,
-- `BORROW_ACTOR_GUC`). A session that SETS it to some agent V around its
-- retiring UPDATE of a claim it writes, and CLEARS it again before inserting
-- the successor, has V recorded as the retirer (398), inserts the successor
-- as itself (so 389's claims trigger never binds V, and V needs no membership
-- anywhere), and then writes the act edge from V, which arm (e) admits. So an
-- application-DSN holder can still credit an arbitrary agent with a
-- supersession it never performed. What this migration does guarantee is that
-- the act edge is from the agent the database recorded as the retirer in this
-- transaction. Closing the gap needs 398's `retired_by` and arm (e) to read a
-- definer-recorded borrow actor instead of the self-settable setting; that is
-- separate, later work.
--
-- ===================================================================
-- 3. EXISTING ROWS AND DEPLOY
-- ===================================================================
--
-- The guard judges writes only; no row changes. A supersede act edge written
-- before 432 whose source is not its predecessor's `retired_by` is the one
-- this migration would have refused; migrations/README.md (432) gives the
-- query. Deploy order: apply 432 only while every running API and MCP
-- binary includes #1323 "feat(db): write the typed retirement record on
-- every retire path": before it, the supersede act wrote no record, so its
-- predecessor's `retired_by` is NULL and 432 would refuse every supersede.
-- Pre-check: no `supersede_claim` act edge written since the last binary
-- deploy has a predecessor with a NULL `retired_by` (the README gives the
-- query). With such a binary every act path writes the act edge from the
-- recorded retirer, so applying 432 refuses only a hand-written act edge.
--
-- ===================================================================
-- UNDO: docs/runbooks/432-undo.sql restores 391's body byte for byte (and
-- with it the unchecked arm e). No rows, tables, triggers or policies change
-- here.
-- **Applied to throwaway databases only, NOT to any deployed database.**
SET LOCAL lock_timeout = '3s';

-- -------------------------------------------------------------------
-- Precondition: the function still carries the body this file re-states
-- (391's). CREATE OR REPLACE replaces a body whole, so applying this over any
-- other body would silently drop that body's arm. Refuse instead. The md5 is
-- of `prosrc`, the exact text between 391's dollar quotes.
-- -------------------------------------------------------------------
DO $$
DECLARE
    v_found text;
BEGIN
    SELECT md5(p.prosrc) INTO v_found FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_edges_authored_source_guard()');
    IF v_found IS DISTINCT FROM '761d5fdc1b78f6018c709ff587b60940' THEN
        RAISE EXCEPTION '432: public.epigraph_edges_authored_source_guard() is not the body '
                        '432 re-states (391''s, md5 761d5fdc1b78f6018c709ff587b60940); found '
                        'md5 %. Another migration re-bodied it, or 391 is not applied; nothing '
                        'was changed', COALESCE(v_found, '(absent)')
            USING ERRCODE = '55000',
                  HINT = 'Apply a reconciling migration that re-states the guard body with '
                         'every delta instead of this one.';
    END IF;
END $$;

-- 391's guard body; deltas: the `432:` lines of arms (b), (c) and (e).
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
                                  AND p.retired_by = NEW.source_id) THEN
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
    'Migration 391 (backlog 5fb527c4), act edges tightened by 432 (backlog 29e5a7dc): an '
    'application session inserts or re-points an AUTHORED edge only from its principal, an '
    'agent it operates, or the target claim''s own author (none of them an act edge), or as a '
    'supersession''s act edge from the predecessor''s retirer recorded in this transaction; '
    'AUT02 (42501) otherwise. See the migration headers.';
