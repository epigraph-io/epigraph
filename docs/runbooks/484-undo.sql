-- Undo migration 484 (operator_team_attach_lock, backlog burndown M1222-179):
-- restore 479's `epigraph_attach_writer_owner()` and
-- `epigraph_claim_frame_attach_lock()` byte for byte, and drop the lock
-- function 484 added.
--
-- ORDER: BEFORE docs/runbooks/479-undo.sql, whose precondition refuses 484's
-- attach body. No binary depends on 484.
--
-- WHAT IT LEAVES: every row, and 484's `_sqlx_migrations` row (re-introducing
-- the rule is a NEW migration).
--
-- Run on the migration (superuser) DSN. One transaction, idempotent. CREATE OR
-- REPLACE keeps the owners and the ACLs.
--
-- PRECONDITION: each live body is 484's (or already the restored one, and for
-- the lock function already gone), else this refuses 55000 and changes nothing:
-- a later migration re-stated the function, and it is undone first.
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_attach text;
    v_frame text;
    v_lock text;
BEGIN
    SELECT md5(p.prosrc) INTO v_attach FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_attach_writer_owner()');
    SELECT md5(p.prosrc) INTO v_frame FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_claim_frame_attach_lock()');
    SELECT md5(p.prosrc) INTO v_lock FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_lock_operator_claim_for_attach(uuid)');
    IF v_attach IS NULL OR v_frame IS NULL
       OR v_attach NOT IN ('3a220e1e019cc18d4bdfff1202dd20e9', '18a52556785554d98d57116e3a726e1d')
       OR v_frame NOT IN ('641606196e063760373229e975e806f4', 'defbd21ec1e8168273e06c4eb8448096') THEN
        RAISE EXCEPTION '484-undo: epigraph_attach_writer_owner (prosrc md5 %) or '
                        'epigraph_claim_frame_attach_lock (prosrc md5 %) is neither 484''s body '
                        'nor the one 484 replaced: a later migration re-stated it. Undo that '
                        'migration first; nothing was changed',
                        COALESCE(v_attach, '(absent)'), COALESCE(v_frame, '(absent)')
              USING ERRCODE = '55000';
    END IF;
    IF v_lock IS NOT NULL AND v_lock <> '64a9f0b0f6e278af0977f482287a7b47' THEN
        RAISE EXCEPTION '484-undo: epigraph_lock_operator_claim_for_attach (prosrc md5 %) is not '
                        '484''s body: a later migration re-stated it. Undo that migration first; '
                        'nothing was changed', v_lock
              USING ERRCODE = '55000';
    END IF;
END $$;

-- 479's bodies.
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
    IF g = ANY (public.epigraph_writable_groups()) THEN
        -- (d) The claim is the session's to write: inherit, decided on the
        -- LOCKED claim row (479). Still public but another group's once we
        -- have waited: on to (g) and (e), as for any such claim.
        SELECT l.o_owner, l.o_vis INTO g, v
          FROM public.epigraph_lock_writable_claim_for_attach(NEW.claim_id) l;
    ELSE
        -- (f) Private and not writable: refused by 077 as before.
        IF v IS DISTINCT FROM 'public' THEN RETURN NEW; END IF;
        -- Public, readable, not writable: decided on the LOCKED claim row (W6).
        -- Privatized or re-owned to a writable group while we waited: left to
        -- 074, and 077 decides, as before.
        SELECT l.o_owner, l.o_vis INTO g, v
          FROM public.epigraph_lock_public_claim_for_attach(NEW.claim_id) l;
    END IF;
    IF NOT FOUND OR g = ANY (public.epigraph_writable_groups()) THEN RETURN NEW; END IF;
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

CREATE OR REPLACE FUNCTION public.epigraph_claim_frame_attach_lock() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT public.epigraph_session_is_privileged_writer() THEN
        PERFORM 1 FROM public.epigraph_lock_writable_claim_for_attach(NEW.claim_id);
    END IF;
    RETURN NEW;
END $$;

DROP FUNCTION IF EXISTS public.epigraph_lock_operator_claim_for_attach(uuid);

COMMIT;
