-- 484: an attach admitted by the operator's team takes the claim row lock too
-- (backlog burndown M1222-179).
--
-- ===================================================================
-- 1. THE RULE
-- ===================================================================
--
-- 479 has an attach by a member of the claim's group, and any attach on a
-- public claim, lock the claim row `FOR NO KEY UPDATE` and decide on the
-- locked row, in the order narrow, publicize and share take:
--
--   claims, in id order  ->  claim_frames  ->  evidence, mass_functions,
--                                              reasoning_traces, challenges
--
-- With this file an attach by an operated agent on a claim of a team its human
-- operator writes (392) does the same, for the same five tables. Of an attach
-- and a narrowing, a publicize or a share of one claim the second waits for
-- the first, and its row has the tenancy the first left on the claim.
--
-- NEW `epigraph_lock_operator_claim_for_attach(uuid)` takes that lock. It
-- returns, and locks, only a claim that is public, of a group in the session's
-- stamped write set, or of one of the operator's teams 392 names for the
-- session, and reads nothing else. It asks 392 with no scope class, the widest
-- form any of 392's policies uses.
--
-- `epigraph_attach_writer_owner()` (114, 469, 479) and
-- `epigraph_claim_frame_attach_lock()` (479) call it when 479's own locks
-- found no claim of theirs: the claim is private and another group's, or
-- became so while the attach waited. In the attach trigger:
--   * a claim that is private once locked is left to 074, which inherits from
--     the claim, and to the policies. Only a public claim reaches the arms that
--     may stamp the writer's own group;
--   * a claim published while the attach waited reaches those arms, as when
--     the attach starts afterwards.
--
-- ===================================================================
-- 2. NOT CHANGED HERE
-- ===================================================================
--
-- Which rows are admitted: 392's policies decide as before, with their own
-- scope classes; none covers a reasoning trace or a challenge. An attach by a
-- direct member, and sessions 114 calls privileged (maintenance), are as 479
-- has them. Edges are not covered. No stored row is changed.
--
-- ===================================================================
-- 3. DEPLOY AND UNDO
-- ===================================================================
--
-- ORDER: after 479, whose order against the binaries (with, or after, those of
-- #1495) is this file's too; none of its own. The precondition refuses
-- (55000) over any body but 479's. An operated agent's attach that runs into a
-- claim lock another transaction holds now waits for it.
-- Undo: `docs/runbooks/484-undo.sql`, BEFORE `479-undo.sql`.
-- **Applied to throwaway databases only.**
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_attach text;
    v_frame text;
BEGIN
    SELECT md5(p.prosrc) INTO v_attach FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_attach_writer_owner()');
    SELECT md5(p.prosrc) INTO v_frame FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_claim_frame_attach_lock()');
    IF v_attach IS DISTINCT FROM '18a52556785554d98d57116e3a726e1d'
       OR v_frame IS DISTINCT FROM 'defbd21ec1e8168273e06c4eb8448096' THEN
        RAISE EXCEPTION '484: epigraph_attach_writer_owner (prosrc md5 %) or '
                        'epigraph_claim_frame_attach_lock (prosrc md5 %) is not the body this '
                        'file was written from (479''s); re-derive 484 from the live bodies. '
                        'Nothing was changed',
                        COALESCE(v_attach, '(absent)'), COALESCE(v_frame, '(absent)')
              USING ERRCODE = '55000';
    END IF;
END $$;

CREATE FUNCTION public.epigraph_lock_operator_claim_for_attach(p_claim uuid)
RETURNS TABLE (o_owner uuid, o_vis character varying(16))
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT c.owner_group_id, c.visibility
      FROM public.claims c
     WHERE c.id = p_claim
       AND (c.visibility = 'public'
            OR c.owner_group_id = ANY (public.epigraph_writable_groups())
            OR c.owner_group_id = ANY (public.epigraph_session_operator_teams(NULL::text[])))
       FOR NO KEY UPDATE
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_lock_operator_claim_for_attach(uuid) FROM PUBLIC;

-- 479's body; delta = arm (h). CREATE OR REPLACE keeps the owner and the ACL.
CREATE OR REPLACE FUNCTION public.epigraph_attach_writer_owner() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = public, pg_temp AS $$
DECLARE g uuid; v character varying(16); w uuid; cls text[]; ops boolean;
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
    -- 392's teams can be asked for (its undo drops the function).
    ops := COALESCE(pg_catalog.has_function_privilege(
               to_regprocedure('public.epigraph_session_operator_teams(text[])'), 'EXECUTE'),
               false);
    IF g = ANY (public.epigraph_writable_groups()) THEN
        -- (d) The claim is the session's to write: inherit, decided on the
        -- LOCKED claim row (479). Still public but another group's once we
        -- have waited: on to (g) and (e), as for any such claim.
        SELECT l.o_owner, l.o_vis INTO g, v
          FROM public.epigraph_lock_writable_claim_for_attach(NEW.claim_id) l;
    ELSIF v = 'public' THEN
        -- (f) Public, readable, not writable: decided on the LOCKED claim row (W6).
        SELECT l.o_owner, l.o_vis INTO g, v
          FROM public.epigraph_lock_public_claim_for_attach(NEW.claim_id) l;
    ELSE
        -- Private and another group's: (h).
        v := NULL;
    END IF;
    -- (h) 484: not public or the session's to write, or no longer so once we
    -- had waited. Perhaps a team's the session's operator writes, whose rows
    -- 392's policies admit: decided on the LOCKED claim row too.
    IF v IS NULL AND ops THEN
        SELECT l.o_owner, l.o_vis INTO g, v
          FROM public.epigraph_lock_operator_claim_for_attach(NEW.claim_id) l;
    END IF;
    -- No row, a private claim, or the session's own: left to 074, which
    -- inherits from the claim, and the policies decide.
    IF v IS DISTINCT FROM 'public' OR g = ANY (public.epigraph_writable_groups()) THEN
        RETURN NEW;
    END IF;
    -- (g) 469: the locked row's owner is a team the session's live human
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
    IF cls IS NOT NULL AND ops THEN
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

-- 479's body; delta = the second lock. CREATE OR REPLACE keeps owner and ACL.
CREATE OR REPLACE FUNCTION public.epigraph_claim_frame_attach_lock() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT public.epigraph_session_is_privileged_writer() THEN
        PERFORM 1 FROM public.epigraph_lock_writable_claim_for_attach(NEW.claim_id);
        -- 484: or a team's the session's operator writes (392).
        IF NOT FOUND AND pg_catalog.has_function_privilege(
               to_regprocedure('public.epigraph_session_operator_teams(text[])'), 'EXECUTE') THEN
            PERFORM 1 FROM public.epigraph_lock_operator_claim_for_attach(NEW.claim_id);
        END IF;
    END IF;
    RETURN NEW;
END $$;

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_lock_operator_claim_for_attach(uuid) '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 484 lock function '
                     'stays owned by the migrating role. Run `epigraph-tenancy-backfill verify` '
                     'before deploying.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION '
                'public.epigraph_lock_operator_claim_for_attach(uuid) TO epigraph_app';
    END IF;
END $$;
