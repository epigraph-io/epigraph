-- ===================================================================
-- 387-undo.sql: take migration 387 (an anchored enrollment's pending
-- credential and its anchor confirmation) back out, in ONE transaction, on
-- the migration (superuser) DSN.
--
-- READ FIRST: roll the API back to a build WITHOUT 387 before running this.
-- A binary built with 387 calls `epigraph_enrollment_pending`,
-- `epigraph_set_passkey_enrollment_pending`,
-- `epigraph_set_enrollment_anchor_challenge` and
-- `epigraph_admit_pending_passkey_enrollment` on every anchored enrollment
-- (42883 once they are gone: every anchored enrollment fails).
--
-- WHAT IT DOES: drops 387's two triggers and their functions, the reader,
-- the three writers and the seven columns (with their two CHECKs), and
-- restores 124's `epigraph_passkey_enrollments_guard_update()` and
-- `epigraph_complete_passkey_enrollment(...)`, verbatim (CREATE OR REPLACE:
-- owner and grants are kept).
--
-- WHAT IT LOSES: every credential pending at that moment (at most 15 minutes
-- of anchored enrollments; measure first:
--   SELECT count(*) FROM passkey_enrollments
--    WHERE pending_at IS NOT NULL AND consumed_at IS NULL AND now() < expires_at;
-- ). Such an enrollment then reads as challenged and unconsumed, so a pre-387
-- binary would complete a NEW registration on it in one ceremony: the defect
-- 387 closed. Close those enrollments by letting them expire before undoing.
--
-- WHAT IT LEAVES: every passkey row, and every
-- `platform.passkey_anchor_confirmed` row already written (`security_events`
-- is append-only). 387's `_sqlx_migrations` row stays; delete it as well if
-- 387 is to be re-applied by `epigraph-migrate`:
--   DELETE FROM _sqlx_migrations WHERE version = 387;
-- Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DROP TRIGGER IF EXISTS passkey_enrollments_guard_insert_pending ON public.passkey_enrollments;
DROP TRIGGER IF EXISTS person_authenticators_guard_insert_pending
    ON public.person_authenticators;
DROP FUNCTION IF EXISTS public.epigraph_passkey_enrollments_guard_insert_pending();
DROP FUNCTION IF EXISTS public.epigraph_person_authenticators_guard_insert_pending();
DROP FUNCTION IF EXISTS public.epigraph_enrollment_pending(uuid);
DROP FUNCTION IF EXISTS public.epigraph_set_passkey_enrollment_pending(uuid, bytea, jsonb, uuid,
                                                                       text, boolean);
DROP FUNCTION IF EXISTS public.epigraph_set_enrollment_anchor_challenge(uuid, jsonb);
DROP FUNCTION IF EXISTS public.epigraph_admit_pending_passkey_enrollment(uuid, bigint, jsonb, jsonb);

-- 124's update guard, verbatim.
CREATE OR REPLACE FUNCTION public.epigraph_passkey_enrollments_guard_update()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public, pg_temp AS $$
BEGIN
    IF (NEW.id, NEW.person_agent_id, NEW.reason, NEW.label, NEW.created_via, NEW.act_id,
        NEW.created_by, NEW.created_at, NEW.expires_at)
       IS DISTINCT FROM
       (OLD.id, OLD.person_agent_id, OLD.reason, OLD.label, OLD.created_via, OLD.act_id,
        OLD.created_by, OLD.created_at, OLD.expires_at) THEN
        RAISE EXCEPTION 'ELV03: enrollment %: only its challenge and its consumption ever '
                        'change; nothing was changed', OLD.id
            USING ERRCODE = 'ELV03';
    END IF;
    IF OLD.consumed_at IS NOT NULL OR now() >= OLD.expires_at THEN
        RAISE EXCEPTION 'ELV04: enrollment % is not live (consumed or expired); open a new one '
                        'with epigraph-operator passkey-enroll', OLD.id
            USING ERRCODE = 'ELV04';
    END IF;
    IF NEW.consumed_at IS NULL AND NEW.authenticator_id IS NULL THEN
        -- The challenge.
        IF NEW.challenge_state IS NULL THEN
            RAISE EXCEPTION 'ELV03: enrollment %: a stored challenge is never cleared', OLD.id
                USING ERRCODE = 'ELV03';
        END IF;
    ELSIF NEW.consumed_at IS DISTINCT FROM now()
          OR NEW.challenge_state IS DISTINCT FROM OLD.challenge_state
          OR NOT EXISTS (SELECT 1 FROM public.person_authenticators a
                          WHERE a.id = NEW.authenticator_id AND a.enrollment_id = OLD.id
                            AND a.person_agent_id = OLD.person_agent_id) THEN
        RAISE EXCEPTION 'ELV03: enrollment % is consumed once, now, by the passkey it admitted, '
                        'and nothing else changes with it', OLD.id
            USING ERRCODE = 'ELV03';
    END IF;
    RETURN NEW;
END $$;

-- 124's completion, verbatim.
CREATE OR REPLACE FUNCTION public.epigraph_complete_passkey_enrollment(
    p_enrollment uuid, p_credential_id bytea, p_passkey jsonb, p_aaguid uuid,
    p_attestation_format text, p_user_verified boolean, p_backup_eligible boolean)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = public, pg_temp AS $$
DECLARE
    v_person uuid;
    v_label  text;
    v_id     uuid;
BEGIN
    SELECT en.person_agent_id, en.label INTO v_person, v_label
      FROM public.passkey_enrollments en WHERE en.id = p_enrollment;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'ELV04: no enrollment %', p_enrollment
            USING ERRCODE = 'ELV04';
    END IF;
    INSERT INTO public.person_authenticators (person_agent_id, credential_id, passkey, aaguid,
                                              attestation_format, user_verified,
                                              backup_eligible, label, enrollment_id)
    VALUES (v_person, p_credential_id, p_passkey, p_aaguid, p_attestation_format,
            p_user_verified, p_backup_eligible, v_label, p_enrollment)
    RETURNING id INTO v_id;
    RETURN v_id;
END $$;

ALTER TABLE public.passkey_enrollments
    DROP CONSTRAINT IF EXISTS passkey_enrollments_anchor_challenge_shape,
    DROP CONSTRAINT IF EXISTS passkey_enrollments_pending_shape,
    DROP COLUMN IF EXISTS anchor_challenge_state,
    DROP COLUMN IF EXISTS pending_at,
    DROP COLUMN IF EXISTS pending_backup_eligible,
    DROP COLUMN IF EXISTS pending_attestation_format,
    DROP COLUMN IF EXISTS pending_aaguid,
    DROP COLUMN IF EXISTS pending_passkey,
    DROP COLUMN IF EXISTS pending_credential_id;

COMMIT;
