-- 446: `claims.retired_into` names a claim that exists, and the typed
-- retirement record stays in step with the claim's currency (backlog
-- de65d02f, partial).
--
-- ===================================================================
-- 1. WHY
-- ===================================================================
--
-- 398 added the typed retirement record (`retired_kind`, `retired_into`,
-- `retired_at`, `retired_by`) and a guard that stamps who and when and limits
-- what `retired_into` may name. Three things were left to the application:
--
--   * nothing kept `retired_into` pointing at a claim: a hard delete of the
--     successor, canonical or retracting claim left a pointer to nothing;
--   * a claim made current again by a statement that does not clear the
--     record kept it, so a current claim said it was retired;
--   * any writer of a retired claim could, in a later transaction, re-point,
--     re-type or clear its record, and 398's guard then stamped THAT writer
--     as the one who retired it.
--
-- ===================================================================
-- 2. WHAT IT DOES (one transaction)
-- ===================================================================
--
--   (0) PRECONDITION (55000, nothing changed): no `retired_into` names a
--       missing claim, and nothing else has the name of (1) or (2) (an index
--       that is INVALID, UNIQUE or differs, a constraint that differs).
--       A role that row security keeps from reading every claim is refused
--       first (42501).
--   (1) THE INDEX `claims_retired_into_idx`, partial on `retired_into IS NOT
--       NULL`: the reverse lookup, and what the foreign key's delete check
--       and its validation read.
--   (2) THE FOREIGN KEY `claims_retired_into_fkey`, `claims_supersedes_fkey`'s
--       rule (NO ACTION: a claim something was retired into is not deleted
--       from under it), DEFERRABLE INITIALLY DEFERRED so that an act may
--       write the pointer before it inserts the successor and one transaction
--       may delete both. Not SET NULL: a retraction must name its retracting
--       claim (398's `claims_retraction_record_shape`), and a referential
--       action runs as the table's owner, past every session guard.
--   (3) THE TRIGGERS, `epigraph_claims_retirement_record_integrity()`
--       (SECURITY INVOKER, reads no table), BEFORE INSERT and BEFORE UPDATE.
--       They sort after 398's guard, so they judge the values it stamped. The
--       update trigger has no column list on purpose: its WHEN sees a column
--       another BEFORE trigger changed. On every session:
--         * REOPEN. A statement that makes a retired claim current and leaves
--           the record as it was has the record cleared.
--         * SR04 (55000). A claim that is current after the statement carries
--           none of the four columns.
--         On a non-privileged session (398's test):
--         * SR02 (42501). The record of a claim that was already retired is
--           not changed or cleared while the claim stays retired. The one
--           change admitted is the second half of a revision: `retired_into`
--           going from NULL to the successor, by the same retirer, in the
--           transaction that retired the claim (`retired_at = now()`).
--         * SR02 also answers a reopen of a RETRACTION, however it is written.
--           No act is meant to take a retraction back, and its `retracted_by`
--           edge would stay. A retracted claim can still gain a duplicate mark
--           or a deprecation marker, and the un-mark or the workflow revival
--           then makes it current on a maintenance connection, as before 446.
--           (4) audits that.
--       A privileged session may re-type a retired claim: the backfill
--       (`epigraph-operator type-retirements`) and its reverse do. Its reopen
--       of a retraction that leaves the record is 398's CHECK's to refuse
--       (23514), as before.
--   (4) THE AUDIT, `epigraph_claims_reopen_audit()`, AFTER UPDATE, on every
--       session: a retired claim with a record that is made current leaves one
--       `security_events` row (`claim.reopen.transitional`) with the record it
--       had, whether the statement cleared the record or left it to (3).
--         * `agent_id` is the session principal. On a claims:admin borrow that
--           is the server agent, so the borrow's caller is in
--           `details.borrow_caller` where the database records one
--           (`epigraph_admin_borrow_caller(uuid)`, looked up at run time: a
--           release without it writes no such key).
--         * The un-mark and the withdrawal reversal also write a record of
--           their own, so those acts leave two. Theirs says who asked and why;
--           this one holds the four columns the reopen destroys, which theirs
--           do not. It is not skipped for them: a skip would need a signal that
--           any session could send. The workflow revival writes no other.
--         * SECURITY DEFINER, so that (5) can reserve the event type. It takes
--           no argument, writes only what the row held, and EXECUTE is revoked:
--           the application role cannot call it or attach it to a table.
--   (5) THE POLICY `security_events_claim_reopen_privileged`: a row of that
--       type is a definer's or a maintenance session's, dated at its insert
--       (396's shape), so the application role cannot write one by hand.
--
-- NOT DONE HERE. Existing rows are not judged (a retirement not yet typed is
-- valid, and so is a raw flip that writes no kind). The shape of the pointer
-- by kind (a revision, identity or merge names a claim, a withdrawal none)
-- and "a retired claim has a kind" wait for the backfill of the older
-- retirements. That a revision's pointer names a claim whose `supersedes` is
-- the retired one is not checked.
--
-- ===================================================================
-- 3. LOCKS, DEPLOY ORDER AND UNDO
-- ===================================================================
--
-- `claims`: SHARE (the index), then SHARE ROW EXCLUSIVE (the key and the
-- triggers), to COMMIT. Writes wait; reads do not, and an open read does not
-- hold 446 up. The work under the lock is one scan of `claims` for the index,
-- then a validation that reads the index. To keep the scan out of it, build the
-- index first, by hand and outside a transaction:
--   CREATE INDEX CONCURRENTLY claims_retired_into_idx ON public.claims
--       USING btree (retired_into) WHERE retired_into IS NOT NULL;
-- and this file keeps it. `security_events`: ACCESS EXCLUSIVE from (5), the last
-- statement, to COMMIT; no scan.
--
-- DEADLOCK. 446 locks `claims`, then `security_events`. A transaction that
-- writes `security_events` first and `claims` second can deadlock with it, and
-- PostgreSQL ends one of the two (40P01). If that is 446, nothing was applied
-- and it can be run again; it may be the other transaction, whose caller then
-- has to retry. Apply it when few writes are running.
--
-- A reopen on a session whose principal has no `agents` row fails (23503,
-- `security_events_agent_id_fkey`): the reopen is not left without its audit.
--
-- Needs 398. Either order with a binary that writes the typed record on
-- every retire path. Re-states no existing function.
--
-- UNDO: `docs/runbooks/446-undo.sql`, before 398's.
-- **Applied to throwaway databases only, NOT to any deployed database.**

SET LOCAL lock_timeout = '3s';

-- -------------------------------------------------------------------
-- (0) PRECONDITION
-- -------------------------------------------------------------------
DO $$
DECLARE
    v_dangling bigint;
    v_def      text;
BEGIN
    -- `claims` is under FORCE ROW LEVEL SECURITY: a role it filters would count
    -- only the rows it sees.
    IF pg_catalog.row_security_active('public.claims') AND NOT public.epigraph_bypass() THEN
        RAISE EXCEPTION '446: role % does not read every row of claims, so it cannot say that no '
                        'retired_into is dangling; nothing was changed', current_user
            USING ERRCODE = '42501',
                  HINT = 'Run as a superuser, a BYPASSRLS role or the maintenance login.';
    END IF;
    SELECT count(*) INTO v_dangling
      FROM public.claims c
     WHERE c.retired_into IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM public.claims k WHERE k.id = c.retired_into);
    IF v_dangling > 0 THEN
        RAISE EXCEPTION '446: % retired claim(s) name a claim that does not exist in '
                        'retired_into; nothing was changed', v_dangling
            USING ERRCODE = '55000',
                  HINT = 'Decide each one (re-type it on the maintenance login) and re-run. The '
                         'rows: SELECT c.id, c.retired_kind, c.retired_into FROM claims c WHERE '
                         'c.retired_into IS NOT NULL AND NOT EXISTS (SELECT 1 FROM claims k '
                         'WHERE k.id = c.retired_into).';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_index i
                WHERE i.indexrelid = to_regclass('public.claims_retired_into_idx')
                  AND NOT (i.indisvalid
                           AND NOT i.indisunique
                           AND i.indrelid = 'public.claims'::regclass
                           AND pg_catalog.pg_get_indexdef(i.indexrelid)
                               LIKE '% USING btree (retired_into) WHERE (retired_into IS NOT NULL)'))
    THEN
        RAISE EXCEPTION '446: claims_retired_into_idx exists but is INVALID (a failed CREATE '
                        'INDEX CONCURRENTLY) or is another index; nothing was changed'
            USING ERRCODE = '55000',
                  HINT = 'DROP INDEX CONCURRENTLY public.claims_retired_into_idx, then re-run.';
    END IF;
    SELECT pg_catalog.pg_get_constraintdef(c.oid) INTO v_def
      FROM pg_catalog.pg_constraint c
     WHERE c.conrelid = 'public.claims'::regclass
       AND c.conname = 'claims_retired_into_fkey'
       AND NOT (c.contype = 'f' AND c.convalidated AND c.condeferrable AND c.condeferred
                AND c.confrelid = c.conrelid
                AND c.confupdtype = 'a' AND c.confdeltype = 'a' AND c.confmatchtype = 's'
                AND c.conkey = ARRAY[(SELECT a.attnum FROM pg_catalog.pg_attribute a
                                       WHERE a.attrelid = c.conrelid
                                         AND a.attname = 'retired_into')]
                AND c.confkey = ARRAY[(SELECT a.attnum FROM pg_catalog.pg_attribute a
                                        WHERE a.attrelid = c.conrelid AND a.attname = 'id')]);
    IF FOUND THEN
        RAISE EXCEPTION '446: claims_retired_into_fkey exists but is another constraint or is not '
                        'validated (%); nothing was changed', v_def
            USING ERRCODE = '55000',
                  HINT = 'Drop it (or validate it, if that is all that differs), then re-run.';
    END IF;
END $$;

-- -------------------------------------------------------------------
-- (1) THE INDEX
-- -------------------------------------------------------------------
CREATE INDEX IF NOT EXISTS claims_retired_into_idx
    ON public.claims USING btree (retired_into)
    WHERE retired_into IS NOT NULL;

-- -------------------------------------------------------------------
-- (2) THE FOREIGN KEY
-- -------------------------------------------------------------------
-- Not DROP CONSTRAINT IF EXISTS: it takes ACCESS EXCLUSIVE, which blocks reads
-- to COMMIT, even when there is nothing to drop. (0) checked an existing one.
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
                    WHERE conrelid = 'public.claims'::regclass
                      AND conname = 'claims_retired_into_fkey') THEN
        ALTER TABLE public.claims
            ADD CONSTRAINT claims_retired_into_fkey
            FOREIGN KEY (retired_into) REFERENCES public.claims (id)
            DEFERRABLE INITIALLY DEFERRED;
    END IF;
END $$;
COMMENT ON CONSTRAINT claims_retired_into_fkey ON public.claims IS
    'Migration 446 (backlog de65d02f): the claim a retirement points at exists at COMMIT; a '
    'claim something was retired into is not deleted from under it.';

-- -------------------------------------------------------------------
-- (3) THE TRIGGERS
-- CREATE OR REPLACE, not DROP: dropping an existing one takes ACCESS EXCLUSIVE.
-- -------------------------------------------------------------------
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
REVOKE ALL ON FUNCTION public.epigraph_claims_retirement_record_integrity() FROM PUBLIC;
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

-- -------------------------------------------------------------------
-- (4) THE AUDIT OF A REOPEN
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
REVOKE ALL ON FUNCTION public.epigraph_claims_reopen_audit() FROM PUBLIC;
COMMENT ON FUNCTION public.epigraph_claims_reopen_audit() IS
    'Migration 446 (backlog de65d02f): one claim.reopen.transitional security_events row, with '
    'the retirement record the claim had, for every retired claim made current again.';

CREATE OR REPLACE TRIGGER claims_retirement_record_reopen_audit
    AFTER UPDATE ON public.claims
    FOR EACH ROW
    WHEN (NOT COALESCE(OLD.is_current, true) AND COALESCE(NEW.is_current, true)
          AND (OLD.retired_kind IS NOT NULL OR OLD.retired_into IS NOT NULL
               OR OLD.retired_at IS NOT NULL OR OLD.retired_by IS NOT NULL))
    EXECUTE FUNCTION public.epigraph_claims_reopen_audit();

-- Ownership, guarded as every such block since 060 is. No grant: a trigger
-- fires without EXECUTE.
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_claims_reopen_audit() '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 446 audit '
                     'function is owned by the migrating role.';
    END IF;
END $$;

-- -------------------------------------------------------------------
-- (5) THE EVENT TYPE IS THE DEFINER'S, in any case and with any white space
-- (`btrim` alone strips only spaces). Last: it locks `security_events`.
-- -------------------------------------------------------------------
DROP POLICY IF EXISTS security_events_claim_reopen_privileged ON public.security_events;
CREATE POLICY security_events_claim_reopen_privileged ON public.security_events
    AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (
        lower(regexp_replace(event_type, '[[:space:]]+', '', 'g')) <> 'claim.reopen.transitional'
        OR ((SELECT public.epigraph_bypass()) AND created_at = pg_catalog.now())
        OR ((SELECT public.epigraph_definer_bypass()) AND created_at = pg_catalog.now()));
