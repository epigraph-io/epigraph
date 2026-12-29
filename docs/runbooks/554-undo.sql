-- Undo migration 554 (named_evidence_owner, backlog burndown E-12): restore
-- 484's `epigraph_attach_writer_owner()` byte for byte.
--
-- ORDER: BEFORE docs/runbooks/484-undo.sql, whose precondition refuses 554's
-- body. First stop or roll back every client that names an evidence owner
-- (`EvidenceRepository::create_for_owner`): afterwards such a call is refused
-- and writes nothing, unless the row would have had that owner anyway.
--
-- WHAT IT LEAVES: every row, with the owner it has, and 554's
-- `_sqlx_migrations` row (re-introducing the rule is a NEW migration).
--
-- Run on the migration (superuser) DSN. One transaction, idempotent. CREATE OR
-- REPLACE keeps the owner and the ACL.
--
-- PRECONDITION: the live body is 554's (or already the restored one), else this
-- refuses 55000 and changes nothing: a later migration re-stated the function,
-- and it is undone first.
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_attach text;
BEGIN
    SELECT md5(p.prosrc) INTO v_attach FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_attach_writer_owner()');
    IF v_attach IS NULL
       OR v_attach NOT IN ('e8bc908fc0f4a93dbea58efea0708705', '3a220e1e019cc18d4bdfff1202dd20e9') THEN
        RAISE EXCEPTION '554-undo: epigraph_attach_writer_owner (prosrc md5 %) is neither 554''s '
                        'body nor the one 554 replaced: a later migration re-stated it. Undo that '
                        'migration first; nothing was changed', COALESCE(v_attach, '(absent)')
              USING ERRCODE = '55000';
    END IF;
END $$;

-- 484's body.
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

COMMIT;
