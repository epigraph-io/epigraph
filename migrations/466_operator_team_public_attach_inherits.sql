-- 466: what an operated agent attaches to a PUBLIC claim of a team its live
-- human operator writes is the TEAM's row, as it already is on that team's
-- group-visible claims (backlog bc68d4f8; completes migration 392).
--
-- ===================================================================
-- 1. WHY
-- ===================================================================
--
-- 392 admits an operated agent's evidence, BBA, label and belief writes on
-- claims owned by a team its operator writes. On a PUBLIC claim of such a team
-- 114's BEFORE INSERT trigger `epigraph_attach_writer_owner()` answered first.
-- It asks only the session's stamped write set, so it took the agent for an
-- outsider and stamped the row writer-owned, in the writer's own group. The
-- same agent's evidence was therefore the team's on a group-visible claim and
-- not the team's on a public one.
--
-- ===================================================================
-- 2. THE RULE (arm (g) of the trigger body)
-- ===================================================================
--
-- On a public claim the stamp does not write, the row is left to inherit the
-- claim's owner when that owner is one of
-- `epigraph_session_operator_teams(<class>)` (392) and the row is one 392's
-- INSERT policies admit:
--
--   evidence        class evidence_write;
--   mass_functions  class edge_write for an edge slot, else evidence_write;
--                   filed by the acting agent, or one of the two shapes the
--                   write paths attribute to a claim's author by convention
--                   (`truth_value_seed`, `edge_factor`), tested on the same
--                   columns as 392's policy.
--
-- Every other row keeps 114's answer: `reasoning_traces` and `challenges`
-- (392 has no policy for them), a BBA filed under another id or in any other
-- shape, a claim of a
-- team the operator does not write, a retired link, a revoked membership, and,
-- while 370's scopes are armed, an agent with no declared scope of the class.
-- 392's function owns all of those tests; none is restated here. A role with no
-- EXECUTE on it, or a database without it, also keeps 114's answer.
--
-- Every answer for a public claim outside the stamp's write set is taken from
-- the claim row 114's `epigraph_lock_public_claim_for_attach` has locked: an
-- attach waits for a change of the claim's owner or visibility in progress and
-- inherits what that change left. 114 took the lock only for a session with a
-- group to own the row; it is taken before that test now.
--
-- NOT CHANGED: edges between two public claims stay the writer's group's
-- (120); rows already stored are not re-owned. An inherited BBA is the team's,
-- so 392's and 274's rules for a team's rows hold for it: the agent re-files its
-- own at the same key, and a writer of the team (or a claims:admin holder)
-- retracts it, as on the team's group-visible claims since 392. A BBA stored
-- under the claim author's id (a seed, an edge factor) is not the agent's to
-- update (392).
--
-- The Rust half is `repos/foreign_attach.rs::FOREIGN_PUBLIC_CLAIM`: it stops
-- counting such a claim as another party's, so `update_with_evidence` moves its
-- truth and merges labels, as on the team's group-visible claims.
--
-- ===================================================================
-- 3. DEPLOY AND UNDO
-- ===================================================================
--
-- Either order with the binaries is safe: with only one half in place an attach
-- still lands, owned by the group that half names. Migration first is the usual
-- order. The precondition below refuses (55000) over any body but 114's.
-- Undo: `docs/runbooks/466-undo.sql`, BEFORE `392-undo.sql`.
-- **Applied to throwaway databases only.**
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_got text;
BEGIN
    SELECT md5(p.prosrc) INTO v_got FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_attach_writer_owner()');
    IF v_got IS DISTINCT FROM 'fc77fa399fe6595fbc3f92cabb61af6f' THEN
        RAISE EXCEPTION '466: epigraph_attach_writer_owner (prosrc md5 %) is not migration '
                        '114''s body; re-derive 466 from the live body. Nothing was changed',
                        v_got
              USING ERRCODE = '55000';
    END IF;
END $$;

-- 114's body with arm (g) added. CREATE OR REPLACE keeps the owner and the ACL
-- (EXECUTE revoked from PUBLIC); SECURITY INVOKER and the path are 114's.
CREATE OR REPLACE FUNCTION public.epigraph_attach_writer_owner() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = public, pg_temp AS $$
DECLARE g uuid; v character varying(16); w uuid; cls text[];
BEGIN
    -- (a) Never caller-declared.
    NEW.writer_owned := false;
    IF NEW.claim_id IS NULL THEN RETURN NEW; END IF;
    -- (b) Privileged: unchanged.
    IF public.epigraph_session_is_privileged_writer() THEN RETURN NEW; END IF;
    -- (c) The session's own RLS-filtered read.
    SELECT c.owner_group_id, c.visibility INTO g, v
      FROM public.claims c WHERE c.id = NEW.claim_id;
    IF NOT FOUND THEN RETURN NEW; END IF;
    -- (d) The claim is the session's to write: inherit, as before.
    IF g = ANY (public.epigraph_writable_groups()) THEN RETURN NEW; END IF;
    -- (f) Private and not writable: refused by 077 as before.
    IF v IS DISTINCT FROM 'public' THEN RETURN NEW; END IF;
    -- Public, readable, not writable: decided on the LOCKED claim row (W6).
    -- Privatized or re-owned to a writable group while we waited: left to 074,
    -- and 077 decides, as before.
    SELECT l.o_owner, l.o_vis INTO g, v
      FROM public.epigraph_lock_public_claim_for_attach(NEW.claim_id) l;
    IF NOT FOUND OR g = ANY (public.epigraph_writable_groups()) THEN RETURN NEW; END IF;
    -- (g) 466: the locked row's owner is a team the session's live human
    -- operator writes, and the row is one 392's policies admit there: inherit,
    -- as (d) does. The three BBA shapes are 392's `mass_functions` INSERT
    -- policy's, column for column.
    IF TG_TABLE_NAME = 'evidence' THEN
        cls := ARRAY['evidence_write'];
    ELSIF TG_TABLE_NAME = 'mass_functions' THEN
        IF NEW.source_agent_id = public.epigraph_principal_id()
           OR (NEW.combination_method = 'truth_value_seed' AND NEW.evidence_id IS NULL
               AND NEW.slot_kind IS NULL AND NEW.perspective_id IS NULL
               AND NEW.source_agent_id = (SELECT c.agent_id FROM public.claims c
                                           WHERE c.id = NEW.claim_id))
           OR (NEW.combination_method = 'edge_factor' AND NEW.evidence_id IS NULL
               AND NEW.slot_kind = 'edge'
               AND NEW.source_agent_id = (SELECT c.agent_id
                                            FROM public.edges e
                                            JOIN public.claims c ON c.id = e.source_id
                                           WHERE e.id = NEW.slot_id
                                             AND e.target_id = NEW.claim_id)) THEN
            cls := CASE WHEN NEW.slot_kind = 'edge' THEN ARRAY['edge_write']
                        ELSE ARRAY['evidence_write'] END;
        END IF;
    END IF;
    IF cls IS NOT NULL
       AND pg_catalog.has_function_privilege(
               to_regprocedure('public.epigraph_session_operator_teams(text[])'), 'EXECUTE') THEN
        IF g = ANY (public.epigraph_session_operator_teams(cls)) THEN RETURN NEW; END IF;
    END IF;
    -- (e) Another party's public claim: the writer's row.
    w := public.epigraph_writer_group();
    IF w IS NULL THEN RETURN NEW; END IF;
    NEW.owner_group_id := w;
    NEW.visibility     := 'public';
    NEW.writer_owned   := true;
    RETURN NEW;
END $$;
