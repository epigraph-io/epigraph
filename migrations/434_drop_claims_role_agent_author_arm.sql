-- 434: the role-holder freeze applies to the ACTING agent only; control over
-- a claim credited to a role-attached agent follows the claim's owner group
-- (ownership program, backlog 2e2c3ec3, unit R3).
--
-- ===================================================================
-- 1. WHY
--
-- Migration 166 reaches its one role-holder check
-- (`epigraph_require_role_holder`, ROL01) three ways. One of them is the
-- BEFORE UPDATE OR DELETE row trigger `claims_role_agent_author` on
-- `claims`, which runs `epigraph_role_agent_write_check()` on the claim's
-- AUTHOR (`OLD.agent_id`, and `NEW.agent_id` on a re-attribution) whoever is
-- stamped. While a role has no live holder, it therefore freezes every claim
-- credited to any of the role's attached agents for EVERY application
-- principal: a live writer of the claim's owner group cannot correct,
-- relabel, retire or delete it until someone holds the role again.
--
-- The ownership program's rule is that the writer is the author (credit) and
-- the owner group holds control. An operator ruling (2026-12-20) settled this
-- unit: drop the row arm, keep the freeze on the acting agent. A claim is
-- controlled by its owner group's live writers and admins; the role-holder
-- rule stops the attached agent itself from writing in its gap, and does not
-- follow the claim's author onto another principal's write. (Which level of
-- the owner group each act needs, e.g. ADMIN to retire or withdraw, is the
-- application gate's job; row security admits by the session's writable
-- groups, and this file changes neither.)
--
-- ===================================================================
-- 2. THE CHANGE
--
-- `DROP TRIGGER claims_role_agent_author ON public.claims`. Nothing else.
--
-- KEPT, unchanged:
--   * `epigraph_role_agent_write_check()` itself (166's body). It is shared
--     by the FOR EACH STATEMENT trigger `role_agent_write_check` on every
--     table the application role writes, `claims` included, which checks the
--     STAMPED principal: the attached agent's own UPDATE, DELETE, INSERT or
--     TRUNCATE in its gap is still refused ROL01. Its ROW branch is now
--     reached by no trigger; it is not re-bodied, so no md5 gate is needed
--     and the statement arm cannot drift.
--   * The operator-binding path (166's re-statements of the writer scope and
--     the attribution check, and the claims trigger that calls them), which
--     checks the AUTHOR of an INSERT, a re-open and a re-attribution. A new
--     claim, a re-open or a restatement credited to an attached agent in its
--     gap is still refused ROL01 there; that path is not this unit's.
--   * Row security, which still decides which sessions may UPDATE or DELETE
--     the claim (the owner group's writable scope).
--
-- WHAT THE DROP ADMITS (intended): in a role's gap, an UPDATE (content,
-- labels, properties, truth, `is_current`) or a DELETE of a claim credited to
-- one of the role's attached agents, by any OTHER principal row security
-- admits, including a session with no principal stamped.
--
-- PRECONDITION: a trigger named `claims_role_agent_author` on `claims` that
-- does not execute `epigraph_role_agent_write_check()` is not 166's, and
-- this file refuses (55000, nothing changed) rather than drop it.
-- POSTCONDITION: the statement arm is still installed on `claims` (55000
-- otherwise), so this file can never leave the acting agent unchecked.
--
-- Undo: docs/runbooks/434-undo.sql (re-creates 166's row trigger verbatim).
-- Pinned by crates/epigraph-db/tests/role_attached_agents.rs
-- (`a_group_writer_patches_a_claim_credited_to_a_gap_role_agent`,
-- `the_attached_agent_itself_is_still_refused_rol01_in_its_gap`,
-- `the_434_undo_restores_the_claims_row_arm`).
--
-- Lock: DROP TRIGGER takes ACCESS EXCLUSIVE on `claims` until COMMIT. The
-- timeout makes a busy table fail this migration fast (re-run it) instead of
-- queueing every claim read and write behind it.
-- ===================================================================

SET LOCAL lock_timeout = '3s';

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_trigger t
                WHERE t.tgrelid = 'public.claims'::regclass
                  AND t.tgname = 'claims_role_agent_author'
                  AND NOT t.tgisinternal
                  AND t.tgfoid IS DISTINCT FROM
                      to_regprocedure('public.epigraph_role_agent_write_check()')::oid) THEN
        RAISE EXCEPTION '434: refusing to drop claims_role_agent_author: the trigger on claims '
                        'by that name does not execute epigraph_role_agent_write_check() '
                        '(not migration 166''s row arm)'
              USING ERRCODE = '55000';
    END IF;
END $$;

DROP TRIGGER IF EXISTS claims_role_agent_author ON public.claims;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_trigger t
                    WHERE t.tgrelid = 'public.claims'::regclass
                      AND t.tgname = 'role_agent_write_check'
                      AND NOT t.tgisinternal
                      AND t.tgenabled <> 'D'
                      AND (t.tgtype & 1) = 0
                      AND t.tgfoid =
                          to_regprocedure('public.epigraph_role_agent_write_check()')::oid) THEN
        RAISE EXCEPTION '434: the role-holder statement arm (role_agent_write_check on claims) '
                        'is not installed; refusing to leave the acting agent unchecked'
              USING ERRCODE = '55000';
    END IF;
END $$;
