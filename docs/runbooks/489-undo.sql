-- ===================================================================
-- 489-undo.sql: take migration 489 (`retired_cause`, `retired_on_behalf_of`
-- and `retired_provenance`; backlog de65d02f) back out, in ONE transaction, on
-- the migration (superuser) DSN.
--
-- ORDER. Roll the binary back FIRST, to one that does not name the three
-- columns: a 489 binary's supersede fails without them (42703, nothing is
-- written). Run this BEFORE `446-undo.sql`, `440-undo.sql` (which refuses over
-- 489's guard) and `398-undo.sql`.
--
-- WHAT IT DISCARDS, for good: every recorded cause, operator and provenance.
-- `supersedes` edges keep the cause in `properties.kind`. The audit rows of
-- reopens keep what they recorded.
--
-- WHAT IT RESTORES, byte for byte: 440's
-- `epigraph_claims_retirement_record_guard()` with 398's triggers, 446's
-- `epigraph_claims_retirement_record_integrity()` with its triggers, and 446's
-- `epigraph_claims_reopen_audit()`. It refuses (55000, nothing changed) when a
-- later migration re-stated one of the three.
--
-- LOCKS: ACCESS EXCLUSIVE on `claims` to COMMIT; no scan. `lock_timeout` gives
-- up after 3 s with nothing changed; re-run.
--
-- WHAT IT LEAVES: 489's `_sqlx_migrations` row. Re-introducing any of it is a
-- NEW migration. Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_fn    text;
    v_below text;
    v_489   text;
    v_found text;
BEGIN
    FOR v_fn, v_below, v_489 IN
        SELECT * FROM (VALUES
            ('public.epigraph_claims_retirement_record_guard()', 'b3b142bc66326542d82afe69bfa8044c', 'e45068725bacfb2be77e6f38bfc72976'),
            ('public.epigraph_claims_retirement_record_integrity()', '6262188c53ea42eed520eed35b17b8f8', '9232c28acd1dfabbeaa352a1861d8935'),
            ('public.epigraph_claims_reopen_audit()', '0e40f4ef18734a114152066a7a46124e', '2f44411ef691ab61e15be70efde734f8')) AS v(fn, below, own)
    LOOP
        SELECT md5(p.prosrc) INTO v_found FROM pg_catalog.pg_proc p
         WHERE p.oid = to_regprocedure(v_fn);
        IF v_found IS NULL OR v_found NOT IN (v_below, v_489) THEN
            RAISE EXCEPTION '489-undo: % has md5 %, neither 489''s body nor the one below it; '
                            'nothing was changed', v_fn, COALESCE(v_found, '(absent)')
                USING ERRCODE = '55000',
                      HINT = 'A later migration re-stated it: undo that one first.';
        END IF;
    END LOOP;
END $$;

-- Migration 440's body, verbatim, and 398's triggers.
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

CREATE OR REPLACE TRIGGER claims_retirement_record_guard_insert
    BEFORE INSERT ON public.claims
    FOR EACH ROW
    WHEN (NEW.retired_kind IS NOT NULL OR NEW.retired_into IS NOT NULL
          OR NEW.retired_at IS NOT NULL OR NEW.retired_by IS NOT NULL)
    EXECUTE FUNCTION public.epigraph_claims_retirement_record_guard();

CREATE OR REPLACE TRIGGER claims_retirement_record_guard_update
    BEFORE UPDATE OF retired_kind, retired_into, retired_at, retired_by ON public.claims
    FOR EACH ROW
    WHEN (OLD.retired_kind IS DISTINCT FROM NEW.retired_kind
          OR OLD.retired_into IS DISTINCT FROM NEW.retired_into
          OR OLD.retired_at IS DISTINCT FROM NEW.retired_at
          OR OLD.retired_by IS DISTINCT FROM NEW.retired_by)
    EXECUTE FUNCTION public.epigraph_claims_retirement_record_guard();

-- Migration 446's two bodies, verbatim, its comment and its triggers.
CREATE OR REPLACE FUNCTION public.epigraph_claims_retirement_record_integrity()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_current  boolean := COALESCE(NEW.is_current, true);
    v_recorded boolean := NEW.retired_kind IS NOT NULL OR NEW.retired_into IS NOT NULL
                          OR NEW.retired_at IS NOT NULL OR NEW.retired_by IS NOT NULL;
    v_changed  boolean := true;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        v_changed := (NEW.retired_kind, NEW.retired_into, NEW.retired_at, NEW.retired_by)
            IS DISTINCT FROM
                     (OLD.retired_kind, OLD.retired_into, OLD.retired_at, OLD.retired_by);
    END IF;

    IF v_current THEN
        IF TG_OP = 'UPDATE' AND OLD.retired_kind = 'retraction'
           AND NOT COALESCE(OLD.is_current, true)
           AND NOT public.epigraph_session_is_privileged_writer() THEN
            RAISE EXCEPTION 'SR02: claim % is retracted, and a retraction is not taken back; '
                            'nothing was written', NEW.id
                USING ERRCODE = '42501',
                      HINT = 'State the claim again as a new claim.';
        END IF;
        -- A retraction on a current row is 398's CHECK's to refuse.
        IF NOT v_recorded OR NEW.retired_kind = 'retraction' THEN
            RETURN NEW;
        END IF;
        IF TG_OP = 'UPDATE' AND NOT v_changed AND NOT COALESCE(OLD.is_current, true) THEN
            -- Reopened by a statement that did not name the record; (4) audits it.
            NEW.retired_kind := NULL;
            NEW.retired_into := NULL;
            NEW.retired_at := NULL;
            NEW.retired_by := NULL;
            RETURN NEW;
        END IF;
        RAISE EXCEPTION 'SR04: claim % is current after this statement, so it carries no '
                        'retirement record; nothing was written', NEW.id
            USING ERRCODE = '55000',
                  HINT = 'Retire the claim in the same statement, or leave retired_kind, '
                         'retired_into, retired_at and retired_by NULL.';
    END IF;

    IF TG_OP = 'UPDATE' AND v_changed AND NOT COALESCE(OLD.is_current, true)
       AND NOT public.epigraph_session_is_privileged_writer()
       -- The second half of a revision, in the act's own transaction.
       AND NOT COALESCE(
               OLD.retired_kind = 'revision' AND NEW.retired_kind = 'revision'
               AND OLD.retired_into IS NULL AND NEW.retired_into IS NOT NULL
               AND OLD.retired_at = pg_catalog.now()
               AND NEW.retired_by IS NOT DISTINCT FROM OLD.retired_by, false) THEN
        RAISE EXCEPTION 'SR02: claim % is already retired, and its retirement record is not '
                        'changed or cleared by a later write; nothing was written', NEW.id
            USING ERRCODE = '42501',
                  HINT = 'The record says who retired the claim, when and into what.';
    END IF;
    RETURN NEW;
END $$;
COMMENT ON FUNCTION public.epigraph_claims_retirement_record_integrity() IS
    'Migration 446 (backlog de65d02f): a current claim carries no retirement record (SR04; a '
    'reopen that leaves the record has it cleared), and a non-privileged session does not '
    'change the record of an already retired claim or reopen a retraction (SR02). See the header.';

CREATE OR REPLACE TRIGGER claims_retirement_record_integrity_insert
    BEFORE INSERT ON public.claims
    FOR EACH ROW
    WHEN (NEW.retired_kind IS NOT NULL OR NEW.retired_into IS NOT NULL
          OR NEW.retired_at IS NOT NULL OR NEW.retired_by IS NOT NULL)
    EXECUTE FUNCTION public.epigraph_claims_retirement_record_integrity();

CREATE OR REPLACE TRIGGER claims_retirement_record_integrity_update
    BEFORE UPDATE ON public.claims
    FOR EACH ROW
    WHEN (OLD.retired_kind IS DISTINCT FROM NEW.retired_kind
          OR OLD.retired_into IS DISTINCT FROM NEW.retired_into
          OR OLD.retired_at IS DISTINCT FROM NEW.retired_at
          OR OLD.retired_by IS DISTINCT FROM NEW.retired_by
          OR (OLD.is_current IS DISTINCT FROM NEW.is_current
              AND (NEW.retired_kind IS NOT NULL OR NEW.retired_into IS NOT NULL
                   OR NEW.retired_at IS NOT NULL OR NEW.retired_by IS NOT NULL)))
    EXECUTE FUNCTION public.epigraph_claims_retirement_record_integrity();

CREATE OR REPLACE FUNCTION public.epigraph_claims_reopen_audit()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_caller  uuid;
    v_details jsonb;
BEGIN
    v_details := pg_catalog.jsonb_build_object(
        'claim_id', OLD.id,
        'prior', pg_catalog.jsonb_build_object(
            'retired_kind', OLD.retired_kind,
            'retired_into', OLD.retired_into,
            'retired_at', OLD.retired_at,
            'retired_by', OLD.retired_by));
    -- Another migration's function, which this one does not need.
    IF pg_catalog.to_regprocedure('public.epigraph_admin_borrow_caller(uuid)') IS NOT NULL THEN
        EXECUTE 'SELECT public.epigraph_admin_borrow_caller($1)' INTO v_caller USING OLD.id;
        IF v_caller IS NOT NULL THEN
            v_details := v_details || pg_catalog.jsonb_build_object('borrow_caller', v_caller);
        END IF;
    END IF;
    INSERT INTO public.security_events (event_type, agent_id, success, details, created_at)
    VALUES ('claim.reopen.transitional', public.epigraph_principal_id(), true, v_details,
            pg_catalog.now());
    RETURN NULL;
END $$;

ALTER TABLE public.claims
    DROP CONSTRAINT IF EXISTS claims_retired_cause_by_kind,
    DROP CONSTRAINT IF EXISTS claims_retired_provenance_known,
    DROP CONSTRAINT IF EXISTS claims_retired_on_behalf_of_typed;
ALTER TABLE public.claims
    DROP COLUMN IF EXISTS retired_cause,
    DROP COLUMN IF EXISTS retired_on_behalf_of,
    DROP COLUMN IF EXISTS retired_provenance;
COMMIT;
