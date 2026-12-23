-- Undo migration 466 (operator_team_public_attach_inherits, backlog bc68d4f8):
-- restore 114's `epigraph_attach_writer_owner()` body, under which an operated
-- agent's evidence and BBAs on a public claim of its operator's team are owned
-- by the agent's own group again.
--
-- ORDER: BEFORE docs/runbooks/392-undo.sql. Roll the binaries built with 466
-- back before 392-undo.sql as well: their write path calls the function that
-- runbook drops. Undoing 466 alone needs no rollback: attaches keep landing,
-- owned by the writer's group.
--
-- WHAT IT LEAVES: every row written under 466, owned by the team; and 466's
-- `_sqlx_migrations` row (re-introducing the rule is a NEW migration).
--
-- Run on the migration (superuser) DSN. One transaction, idempotent. CREATE OR
-- REPLACE keeps the function's owner and ACL.
--
-- PRECONDITION: the live body is 466's (or already 114's), else this refuses
-- 55000 and changes nothing: a later migration re-stated the function, and it
-- is undone first.
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_got text;
BEGIN
    SELECT md5(p.prosrc) INTO v_got FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_attach_writer_owner()');
    IF v_got IS DISTINCT FROM '282e466a7d81eeb75e56044f19e01851'
       AND v_got IS DISTINCT FROM 'fc77fa399fe6595fbc3f92cabb61af6f' THEN
        RAISE EXCEPTION '466-undo: epigraph_attach_writer_owner (prosrc md5 %) is neither '
                        '466''s body nor 114''s: a later migration re-stated it. Undo that '
                        'migration first; nothing was changed', v_got
              USING ERRCODE = '55000';
    END IF;
END $$;

CREATE OR REPLACE FUNCTION public.epigraph_attach_writer_owner() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = public, pg_temp AS $$
DECLARE g uuid; v character varying(16); w uuid;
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
    -- (e) Public, readable, not writable: the writer's row.
    w := public.epigraph_writer_group();
    IF w IS NULL THEN RETURN NEW; END IF;
    -- ... decided on the LOCKED claim row (W6). Privatized or re-owned to a
    -- writable group while we waited: left to 074, and 077 decides, as before.
    SELECT l.o_owner, l.o_vis INTO g, v
      FROM public.epigraph_lock_public_claim_for_attach(NEW.claim_id) l;
    IF NOT FOUND OR g = ANY (public.epigraph_writable_groups()) THEN RETURN NEW; END IF;
    NEW.owner_group_id := w;
    NEW.visibility     := 'public';
    NEW.writer_owned   := true;
    RETURN NEW;
END $$;

COMMIT;
