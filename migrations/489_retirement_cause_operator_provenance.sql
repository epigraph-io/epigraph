-- 489: the typed retirement record also says why a claim was retired, for
-- which operator the retiring agent acted, and whether the record was written
-- by the act or afterwards (backlog de65d02f, partial).
--
-- ===================================================================
-- 1. WHAT IT ADDS
-- ===================================================================
--
-- 398 gave a retired claim `retired_kind`, `retired_into`, `retired_at` and
-- `retired_by`; 446 kept them in step with the claim's currency. Three
-- nullable columns complete the record, with no default and no row changed:
--
--   * `retired_cause`: a revision is a `correction`, an `update` or a
--     `restatement`; a withdrawal was `withdrawn`, `refuted`, `expired` or
--     `deprecated`. No other kind has one. The writer supplies it, and the
--     CHECK keeps it to its kind. Recorded only: nothing in the database
--     reads it.
--   * `retired_on_behalf_of`: the operator the retirer acted for (107's live
--     operator link, `epigraph_operator_actor`), as it was at the act. NULL
--     when the retirer has no live link. It says nothing about authorship. No
--     foreign key, as `retired_by` has none. 475's rule on who is a principal
--     needs no arm for it: the value comes from `operator_links`, which that
--     rule reads.
--   * `retired_provenance`: `live` when the act that retired the claim wrote
--     the record, `backfilled` when it was typed afterwards.
--
-- The three CHECKs ask for a kind by name (`retired_kind IS NOT NULL AND ...`):
-- a comparison with a NULL kind is NULL, which a CHECK admits. NOT VALID, as
-- 398's were: they hold for every write from here, every row found here has
-- the three columns NULL, and nothing is scanned under ACCESS EXCLUSIVE.
--
-- ===================================================================
-- 2. WHAT IT RE-STATES (each only over the body it names, else 55000)
-- ===================================================================
--
--   * `epigraph_claims_retirement_record_guard()` (440's body). On an
--     application session the operator and `live` are stamped by the statement
--     that retires the claim, whatever it supplied, and a later statement keeps
--     them: a revision is written in two statements, and a link that changes
--     between them must not change the record. A privileged session keeps what
--     it supplies, and a statement there that retires a claim without saying
--     gets `live` and the operator of the `retired_by` it named. A row a
--     privileged session INSERTs already retired, or types later, is left as
--     supplied: the database cannot tell a restore from an act.
--     On every session, taking the kind away takes these three with it, so a
--     writer that names 398's four columns only keeps working.
--   * `epigraph_claims_retirement_record_integrity()` (446's body): SR02,
--     SR04 and the clearing on a reopen cover all seven columns.
--   * `epigraph_claims_reopen_audit()` (446's body): the audited prior record
--     has all seven.
--
-- The four triggers of the first two are replaced to name the new columns.
--
-- ===================================================================
-- 3. LOCKS, DEPLOY ORDER AND UNDO
-- ===================================================================
--
-- `claims`: ACCESS EXCLUSIVE to COMMIT, for catalog changes only (no scan, no
-- rewrite). `lock_timeout` gives up after 3 s with nothing changed; re-run.
--
-- Migrate FIRST: a binary that writes a cause names a column this adds. An
-- older binary works on the new schema: its retirements get the operator and
-- `live`, and no cause. A claim retired before this keeps the three NULL.
--
-- UNDO: `docs/runbooks/489-undo.sql`, before 446's, 440's and 398's.
-- **Applied to throwaway databases only, NOT to any deployed database.**

SET LOCAL lock_timeout = '3s';

-- -------------------------------------------------------------------
-- (0) PRECONDITION
-- -------------------------------------------------------------------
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
            RAISE EXCEPTION '489: % has md5 %, neither the body 489 re-states nor 489''s own; '
                            'nothing was changed', v_fn, COALESCE(v_found, '(absent)')
                USING ERRCODE = '55000',
                      HINT = 'A later migration re-stated it: re-state it with both changes in a new one.';
        END IF;
    END LOOP;
END $$;

-- -------------------------------------------------------------------
-- (1) THE COLUMNS AND THEIR CHECKS
-- -------------------------------------------------------------------
ALTER TABLE public.claims
    ADD COLUMN IF NOT EXISTS retired_cause text NULL,
    ADD COLUMN IF NOT EXISTS retired_on_behalf_of uuid NULL,
    ADD COLUMN IF NOT EXISTS retired_provenance text NULL;

COMMENT ON COLUMN public.claims.retired_cause IS
    'Why, within the kind: a revision is a correction, an update or a restatement; a withdrawal '
    'was withdrawn, refuted, expired or deprecated. Recorded only: it moves no belief and no '
    'edge. NULL when the act named none, and for every other kind (migration 489).';
COMMENT ON COLUMN public.claims.retired_on_behalf_of IS
    'The operator the retiring agent acted for when it retired the claim, by a live operator '
    'link; NULL when there was none. Not a claim of authorship. The database''s word on an '
    'application session (migration 489).';
COMMENT ON COLUMN public.claims.retired_provenance IS
    'live: written by the act that retired the claim. backfilled: typed afterwards from other '
    'records. NULL: retired before migration 489, or typed without saying (migration 489).';

DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
                    WHERE conrelid = 'public.claims'::regclass
                      AND conname = 'claims_retired_cause_by_kind') THEN
        ALTER TABLE public.claims ADD CONSTRAINT claims_retired_cause_by_kind
            CHECK (retired_cause IS NULL
                   OR (retired_kind IS NOT NULL
                       AND ((retired_kind = 'revision'
                             AND retired_cause IN ('correction', 'update', 'restatement'))
                         OR (retired_kind = 'withdrawal'
                             AND retired_cause IN ('withdrawn', 'refuted', 'expired',
                                                   'deprecated'))))) NOT VALID;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
                    WHERE conrelid = 'public.claims'::regclass
                      AND conname = 'claims_retired_provenance_known') THEN
        ALTER TABLE public.claims ADD CONSTRAINT claims_retired_provenance_known
            CHECK (retired_provenance IS NULL
                   OR (retired_kind IS NOT NULL
                       AND retired_provenance IN ('live', 'backfilled'))) NOT VALID;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
                    WHERE conrelid = 'public.claims'::regclass
                      AND conname = 'claims_retired_on_behalf_of_typed') THEN
        ALTER TABLE public.claims ADD CONSTRAINT claims_retired_on_behalf_of_typed
            CHECK (retired_on_behalf_of IS NULL OR retired_kind IS NOT NULL) NOT VALID;
    END IF;
END $$;

-- -------------------------------------------------------------------
-- (2) WHO, WHEN AND FOR WHOM: 440's body; deltas: the `489` blocks.
-- -------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.epigraph_claims_retirement_record_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    v_actor uuid;
    v_retires boolean := true;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        v_retires := COALESCE(OLD.is_current, true);
        -- 489: a statement that takes the kind away and leaves these three (an
        -- un-mark, a revival, a reversal that names 398's columns only) takes
        -- them with it, on every session.
        IF OLD.retired_kind IS NOT NULL AND NEW.retired_kind IS NULL
           AND (NEW.retired_cause, NEW.retired_on_behalf_of, NEW.retired_provenance)
               IS NOT DISTINCT FROM
               (OLD.retired_cause, OLD.retired_on_behalf_of, OLD.retired_provenance) THEN
            NEW.retired_cause := NULL;
            NEW.retired_on_behalf_of := NULL;
            NEW.retired_provenance := NULL;
        END IF;
    END IF;
    IF public.epigraph_session_is_privileged_writer() THEN
        -- 489: the statement that retires a claim is a live record, unless it
        -- says otherwise. Typing a claim retired earlier is not.
        IF TG_OP = 'UPDATE' AND v_retires AND NEW.retired_kind IS NOT NULL THEN
            NEW.retired_provenance := COALESCE(NEW.retired_provenance, 'live');
            NEW.retired_on_behalf_of := COALESCE(
                NEW.retired_on_behalf_of,
                (SELECT NULLIF(o.operator_id, NEW.retired_by)
                   FROM public.epigraph_operator_actor(NEW.retired_by) o));
        END IF;
        RETURN NEW;
    END IF;
    -- Who and when are the database's word. 440: on a claims:admin borrow the
    -- caller is the one 439's definer RECORDED for this claim, in this
    -- transaction, under this principal; otherwise it is the principal.
    IF NEW.retired_kind IS NULL THEN
        NEW.retired_by := NULL;
        NEW.retired_at := NULL;
        NEW.retired_on_behalf_of := NULL;
        NEW.retired_provenance := NULL;
    ELSE
        v_actor := COALESCE(public.epigraph_admin_borrow_caller(NEW.id),
                            public.epigraph_principal_id());
        NEW.retired_by := v_actor;
        NEW.retired_at := now();
        -- 489: likewise the operator the retirer acts for and that the record
        -- is live. Taken once, by the statement that retires the claim: a
        -- later one keeps what that one recorded.
        IF v_retires THEN
            NEW.retired_provenance := 'live';
            NEW.retired_on_behalf_of :=
                (SELECT NULLIF(o.operator_id, v_actor)
                   FROM public.epigraph_operator_actor(v_actor) o);
        ELSE
            NEW.retired_provenance := OLD.retired_provenance;
            NEW.retired_on_behalf_of := OLD.retired_on_behalf_of;
        END IF;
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
          OR NEW.retired_at IS NOT NULL OR NEW.retired_by IS NOT NULL
          OR NEW.retired_cause IS NOT NULL
          OR NEW.retired_on_behalf_of IS NOT NULL
          OR NEW.retired_provenance IS NOT NULL)
    EXECUTE FUNCTION public.epigraph_claims_retirement_record_guard();

CREATE OR REPLACE TRIGGER claims_retirement_record_guard_update
    BEFORE UPDATE OF retired_kind, retired_into, retired_at, retired_by, retired_cause,
                     retired_on_behalf_of, retired_provenance ON public.claims
    FOR EACH ROW
    WHEN (OLD.retired_kind IS DISTINCT FROM NEW.retired_kind
          OR OLD.retired_into IS DISTINCT FROM NEW.retired_into
          OR OLD.retired_at IS DISTINCT FROM NEW.retired_at
          OR OLD.retired_by IS DISTINCT FROM NEW.retired_by
          OR OLD.retired_cause IS DISTINCT FROM NEW.retired_cause
          OR OLD.retired_on_behalf_of IS DISTINCT FROM NEW.retired_on_behalf_of
          OR OLD.retired_provenance IS DISTINCT FROM NEW.retired_provenance)
    EXECUTE FUNCTION public.epigraph_claims_retirement_record_guard();

-- -------------------------------------------------------------------
-- (3) IN STEP WITH CURRENCY: 446's body, over all seven columns.
-- -------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.epigraph_claims_retirement_record_integrity()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_current  boolean := COALESCE(NEW.is_current, true);
    v_recorded boolean := NEW.retired_kind IS NOT NULL OR NEW.retired_into IS NOT NULL
                          OR NEW.retired_at IS NOT NULL OR NEW.retired_by IS NOT NULL
                          OR NEW.retired_cause IS NOT NULL
                          OR NEW.retired_on_behalf_of IS NOT NULL
                          OR NEW.retired_provenance IS NOT NULL;
    v_changed  boolean := true;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        v_changed := (NEW.retired_kind, NEW.retired_into, NEW.retired_at, NEW.retired_by,
                      NEW.retired_cause, NEW.retired_on_behalf_of, NEW.retired_provenance)
            IS DISTINCT FROM
                     (OLD.retired_kind, OLD.retired_into, OLD.retired_at, OLD.retired_by,
                      OLD.retired_cause, OLD.retired_on_behalf_of, OLD.retired_provenance);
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
            NEW.retired_cause := NULL;
            NEW.retired_on_behalf_of := NULL;
            NEW.retired_provenance := NULL;
            RETURN NEW;
        END IF;
        RAISE EXCEPTION 'SR04: claim % is current after this statement, so it carries no '
                        'retirement record; nothing was written', NEW.id
            USING ERRCODE = '55000',
                  HINT = 'Retire the claim in the same statement, or leave every retired_ '
                         'column NULL.';
    END IF;

    IF TG_OP = 'UPDATE' AND v_changed AND NOT COALESCE(OLD.is_current, true)
       AND NOT public.epigraph_session_is_privileged_writer()
       -- The second half of a revision, in the act's own transaction.
       AND NOT COALESCE(
               OLD.retired_kind = 'revision' AND NEW.retired_kind = 'revision'
               AND OLD.retired_into IS NULL AND NEW.retired_into IS NOT NULL
               AND OLD.retired_at = pg_catalog.now()
               AND NEW.retired_by IS NOT DISTINCT FROM OLD.retired_by
               AND (NEW.retired_cause, NEW.retired_on_behalf_of, NEW.retired_provenance)
                   IS NOT DISTINCT FROM
                   (OLD.retired_cause, OLD.retired_on_behalf_of, OLD.retired_provenance),
               false) THEN
        RAISE EXCEPTION 'SR02: claim % is already retired, and its retirement record is not '
                        'changed or cleared by a later write; nothing was written', NEW.id
            USING ERRCODE = '42501',
                  HINT = 'The record says who retired the claim, when and into what.';
    END IF;
    RETURN NEW;
END $$;
COMMENT ON FUNCTION public.epigraph_claims_retirement_record_integrity() IS
    'Migrations 446 and 489 (backlog de65d02f): a current claim carries no retirement record '
    '(SR04; a reopen that leaves the record has it cleared), and a non-privileged session does '
    'not change the record of an already retired claim or reopen a retraction (SR02).';

CREATE OR REPLACE TRIGGER claims_retirement_record_integrity_insert
    BEFORE INSERT ON public.claims
    FOR EACH ROW
    WHEN (NEW.retired_kind IS NOT NULL OR NEW.retired_into IS NOT NULL
          OR NEW.retired_at IS NOT NULL OR NEW.retired_by IS NOT NULL
          OR NEW.retired_cause IS NOT NULL
          OR NEW.retired_on_behalf_of IS NOT NULL
          OR NEW.retired_provenance IS NOT NULL)
    EXECUTE FUNCTION public.epigraph_claims_retirement_record_integrity();

CREATE OR REPLACE TRIGGER claims_retirement_record_integrity_update
    BEFORE UPDATE ON public.claims
    FOR EACH ROW
    WHEN (OLD.retired_kind IS DISTINCT FROM NEW.retired_kind
          OR OLD.retired_into IS DISTINCT FROM NEW.retired_into
          OR OLD.retired_at IS DISTINCT FROM NEW.retired_at
          OR OLD.retired_by IS DISTINCT FROM NEW.retired_by
          OR OLD.retired_cause IS DISTINCT FROM NEW.retired_cause
          OR OLD.retired_on_behalf_of IS DISTINCT FROM NEW.retired_on_behalf_of
          OR OLD.retired_provenance IS DISTINCT FROM NEW.retired_provenance
          OR (OLD.is_current IS DISTINCT FROM NEW.is_current
              AND (NEW.retired_kind IS NOT NULL OR NEW.retired_into IS NOT NULL
                   OR NEW.retired_at IS NOT NULL OR NEW.retired_by IS NOT NULL)))
    EXECUTE FUNCTION public.epigraph_claims_retirement_record_integrity();

-- -------------------------------------------------------------------
-- (4) THE REOPEN'S AUDIT: 446's body, with the whole prior record. Its trigger,
-- owner and grants are unchanged.
-- -------------------------------------------------------------------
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
            'retired_by', OLD.retired_by,
            'retired_cause', OLD.retired_cause,
            'retired_on_behalf_of', OLD.retired_on_behalf_of,
            'retired_provenance', OLD.retired_provenance));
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
