-- 387: an anchored passkey enrollment holds its new credential PENDING and
-- admits it only after the anchor confirms THAT credential (backlog 904b99cb,
-- phase 1, and e4dda9cb, phase 2).
--
-- ===================================================================
-- 1. WHY
--
-- 200's anchored path registers a person's later passkey, without
-- attestation, on a `passkey.register` act that one of their hardware-attested
-- passkeys (the ANCHOR) confirmed. The act's confirmation commits to "register
-- a passkey for this person, with this label and reason"; it does not commit
-- to WHICH credential. Whoever first opened the 15-minute
-- `/elevate/enroll/<id>` link registered their own key, recorded at once
-- through 124's `epigraph_complete_passkey_enrollment`: the maintenance-DSN
-- holder who opened the enrollment, or anyone the link reached. On the
-- anchored path they needed no hardware at all. docs/deploy.md mitigated
-- that by procedure only ("Hand the link only to the person ...").
--
-- After this migration the anchored path takes TWO ceremonies on two devices:
--   1. the new device registers its credential; the API verifies it and
--      records it PENDING on the enrollment (it is not a passkey yet: it is
--      in no `person_authenticators` row, so it elevates and confirms
--      nothing);
--   2. the anchor asserts, with user verification, over a challenge that
--      commits to the enrollment id, the pending credential's id and its
--      public key, and a server nonce
--      (`epigraph_passkey::anchor_challenge`); the API verifies the assertion
--      against the anchor's stored key and the challenge it RECOMPUTES from
--      these rows, and only then admits the pending credential.
-- The first pending credential is final for the enrollment: any other
-- credential registered on the same link is refused, and so is a restarted
-- registration.
--
-- ===================================================================
-- 2. THE CHANGE
--
-- (a) `passkey_enrollments` gains the pending credential
--     (`pending_credential_id`, `pending_passkey`, `pending_aaguid`,
--     `pending_attestation_format`, `pending_backup_eligible`, `pending_at`)
--     and the anchor ceremony's state (`anchor_challenge_state`, which holds
--     its nonce). Two CHECKs: the pending columns are all set or all NULL,
--     only on an act enrollment (`created_via = 'confirmed_act'`), with
--     `person_authenticators`' own shapes; an anchor state only beside a
--     pending credential.
-- (b) `epigraph_passkey_enrollments_guard_insert_pending()`, BEFORE INSERT on
--     `passkey_enrollments`: an enrollment is born with none of them (124's
--     insert guard predates the columns).
-- (c) 124's `epigraph_passkey_enrollments_guard_update()`, RE-STATED on its
--     own path (`public, pg_temp`); every rule of 124's body is kept, and:
--       * a pending credential is set ONCE, at `now()`, over a stored
--         registration challenge, on an act enrollment, with no anchor state
--         (ELV03 otherwise);
--       * once one is pending, the registration challenge and the pending
--         columns never change again (ELV03: "any other credential using the
--         same link is refused"); only the anchor state may be stored
--         (any number of times: a restarted anchor ceremony overwrites it);
--       * an anchor state needs a pending credential (ELV04);
--       * the consumption keeps the pending columns and the anchor state, and
--         on an enrollment with a pending credential it must be by a passkey
--         carrying that credential id.
-- (d) `epigraph_person_authenticators_guard_insert_pending()`, BEFORE INSERT
--     on `person_authenticators` (after 124's `..._guard_insert`, which
--     locks the enrollment, and 200's `..._guard_insert_act_confirmer`;
--     triggers fire in name order): a passkey recorded on an enrollment with
--     a pending credential must BE that credential (id, stored credential,
--     AAGUID, format, backup-eligible flag; ELV03), and an anchor ceremony
--     must have been started (ELV04). Whatever login inserts.
-- (e) 124's `epigraph_complete_passkey_enrollment(...)`, RE-STATED on its own
--     path: refuses (ELV03) an enrollment with a pending credential, which is
--     admitted only through (h). Otherwise 124's body.
-- (f) `epigraph_enrollment_pending(enrollment)`: app-callable reader, STABLE,
--     keyed by the enrollment id like 124's `epigraph_enrollment_for_ceremony`.
--     One row only while the enrollment is live and holds a pending
--     credential: that credential, the anchor state, and the ANCHOR's stored
--     signature counter (informational: (h) is what compares it, under the
--     anchor's row lock; 200's reader serves no counter). It enumerates
--     nothing.
-- (g) `epigraph_set_passkey_enrollment_pending(enrollment, credential id,
--     credential, aaguid, format, backup-eligible)` and
--     `epigraph_set_enrollment_anchor_challenge(enrollment, state)`:
--     app-callable writers; (c) decides what is admitted. A credential id
--     already registered is refused at the pending write (23505, as the
--     completion's unique key would refuse it later).
-- (h) `epigraph_admit_pending_passkey_enrollment(enrollment, anchor counter,
--     evidence, anchor state) -> uuid`: app-callable. Under the
--     enrollment's row lock, and the anchor's (the act's confirming passkey,
--     which must be live: ELV04): the anchor's counter must advance past its
--     stored one unless both are 0. The counter is this function's to judge,
--     not the API library's (which reports it, as for 125's and 130's
--     confirmations): a counter that did not advance (a cloned anchor, or a
--     race with another use of it) is REFUSED AND AUDITED: one
--     `platform.passkey_counter_regressed` row (125's and 130's shape, with
--     the enrollment and the act), nothing else changes (the credential
--     stays pending, the enrollment live), and the function RETURNS NULL, so
--     the audit row commits with the refusal (a RAISE would roll it back).
--     Otherwise the anchor's use is recorded (`last_used_at`, `sign_count`,
--     through 124's update guard); the passkey is INSERTED FROM THE PENDING COLUMNS (never
--     from the caller), which consumes the enrollment (124's audit trigger,
--     `platform.passkey_registered`) and passes 200's and 285's triggers as
--     any act enrollment does; and ONE `platform.passkey_anchor_confirmed`
--     row records the enrollment, the act, the anchor, the credential, the
--     anchor's assertion evidence (the challenge and the client's response,
--     for `epigraph_passkey::Passkeys::reverify` later) and the anchor
--     ceremony's state the API VERIFIED the assertion against (its nonce:
--     with the credential and the enrollment id it recomputes the challenge,
--     `epigraph_passkey::anchor_challenge`). The caller's state is recorded,
--     not the stored one: a new anchor challenge stored between the API's
--     read and this admit replaces the stored nonce, and the undo drops the
--     column, so only the event keeps the nonce the signature is over.
--     Returns the passkey's id (NULL: the counter refusal above).
--
-- WHAT THE DATABASE DOES NOT DECIDE: it cannot verify a signature. The API
-- verifies the anchor's assertion before (h); a holder of the REQUEST DSN and
-- a live enrollment id can call (g) and (h) directly with values of its
-- choosing, as it could always call 124's completion (docs/deploy.md
-- "What remains"). What this migration closes is the LINK: a person holding
-- only the enrollment URL, or the maintenance-DSN holder who opened it, can
-- no longer get a credential of theirs admitted through the API without the
-- anchor's signature over that credential.
--
-- WHAT THE READER REVEALS, to a holder of the request DSN and a live
-- enrollment id: the pending credential (its id, its public key, the
-- attestation the API kept with it) and the anchor's signature counter.
-- 200's reader already serves the anchor's whole stored credential to the
-- same caller; no secret among them.
--
-- OWNERS AND GRANTS (role-guarded as every such block since 060): every new
-- function owned by `epigraph_maintenance`, whose frame passes the tables'
-- definer-bypass policies; EXECUTE revoked from PUBLIC; the reader and the
-- three writers granted to `epigraph_app` (the enrollment page) and
-- `epigraph_maintenance`; the two trigger functions to nobody. The re-stated
-- 124 functions keep 124's owner and grants (CREATE OR REPLACE keeps both).
-- REGISTERED in `crates/epigraph-cli/src/bin/tenancy_backfill.rs`
-- (`DEFERRED_DEFINER_FUNCTIONS` at 387, the grant register, the exempt
-- triggers). Under a non-bypassing owner the reader answers no row (every
-- anchor ceremony answers that nothing is pending: fail CLOSED, nothing is
-- admitted), the writers update no row (ELV04, loud), the admit reads no
-- enrollment (ELV04, loud), and the two guards read no enrollment and let a
-- row through: the insert guard then lets a direct insert of another
-- credential through (only a maintenance or definer frame inserts there),
-- the birth guard is a shape check (no read).
--
-- ===================================================================
-- 3. DEPLOY ORDER AND UNDO
--
-- Apply BEFORE the API binary of this change: it calls (f), (g) and (h)
-- (42883 without them). An older API binary runs on 387 unchanged: it never
-- sets a pending credential, so (c), (d) and (e) refuse nothing it does (its
-- anchored enrollments complete in one ceremony, as before 387, until the new
-- binary is deployed).
--
-- UNDO: `docs/runbooks/387-undo.sql`, only after rolling the API back to a
-- build without this change. It restores 124's bodies and drops the columns
-- (and so any credential pending at that moment: its enrollment then reads
-- unstarted-but-challenged, and the old binary's finish would complete a NEW
-- registration on it), the triggers and the functions. The
-- `platform.passkey_anchor_confirmed` rows stay (`security_events` is
-- append-only).
SET LOCAL lock_timeout = '3s';

-- (a) The columns.
ALTER TABLE public.passkey_enrollments
    ADD COLUMN pending_credential_id      bytea,
    ADD COLUMN pending_passkey            jsonb,
    ADD COLUMN pending_aaguid             uuid,
    ADD COLUMN pending_attestation_format text,
    ADD COLUMN pending_backup_eligible    boolean,
    ADD COLUMN pending_at                 timestamptz,
    ADD COLUMN anchor_challenge_state     jsonb,
    ADD CONSTRAINT passkey_enrollments_pending_shape CHECK (
        (pending_at IS NULL) = (pending_credential_id IS NULL)
        AND (pending_at IS NULL) = (pending_passkey IS NULL)
        AND (pending_at IS NULL) = (pending_aaguid IS NULL)
        AND (pending_at IS NULL) = (pending_attestation_format IS NULL)
        AND (pending_at IS NULL) = (pending_backup_eligible IS NULL)
        AND (pending_at IS NULL OR created_via = 'confirmed_act')
        AND (pending_credential_id IS NULL
             OR length(pending_credential_id) BETWEEN 16 AND 1023)
        AND (pending_passkey IS NULL OR jsonb_typeof(pending_passkey) = 'object')
        AND (pending_attestation_format IS NULL
             OR pending_attestation_format ~ '^[a-z][a-z0-9-]*$')),
    ADD CONSTRAINT passkey_enrollments_anchor_challenge_shape CHECK (
        anchor_challenge_state IS NULL
        OR (pending_at IS NOT NULL AND jsonb_typeof(anchor_challenge_state) = 'object'));

-- (b) Born with none of them.
CREATE OR REPLACE FUNCTION public.epigraph_passkey_enrollments_guard_insert_pending()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NEW.pending_credential_id IS NOT NULL OR NEW.pending_passkey IS NOT NULL
       OR NEW.pending_aaguid IS NOT NULL OR NEW.pending_attestation_format IS NOT NULL
       OR NEW.pending_backup_eligible IS NOT NULL OR NEW.pending_at IS NOT NULL
       OR NEW.anchor_challenge_state IS NOT NULL THEN
        RAISE EXCEPTION 'ELV03: an enrollment is opened with no pending credential and no anchor '
                        'ceremony; they are recorded by the ceremony'
            USING ERRCODE = 'ELV03';
    END IF;
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_passkey_enrollments_guard_insert_pending()
    FROM PUBLIC;

DROP TRIGGER IF EXISTS passkey_enrollments_guard_insert_pending ON public.passkey_enrollments;
CREATE TRIGGER passkey_enrollments_guard_insert_pending
    BEFORE INSERT ON public.passkey_enrollments
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_passkey_enrollments_guard_insert_pending();

-- (c) 124's update guard, re-stated: the pending credential and the anchor
-- ceremony.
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
        -- The challenge, the pending credential or the anchor ceremony.
        IF NEW.challenge_state IS NULL THEN
            RAISE EXCEPTION 'ELV03: enrollment %: a stored challenge is never cleared', OLD.id
                USING ERRCODE = 'ELV03';
        END IF;
        IF OLD.pending_at IS NOT NULL THEN
            -- A credential is pending: it, and the registration challenge it
            -- answered, are final; only the anchor ceremony moves.
            IF (NEW.challenge_state, NEW.pending_credential_id, NEW.pending_passkey,
                NEW.pending_aaguid, NEW.pending_attestation_format,
                NEW.pending_backup_eligible, NEW.pending_at)
               IS DISTINCT FROM
               (OLD.challenge_state, OLD.pending_credential_id, OLD.pending_passkey,
                OLD.pending_aaguid, OLD.pending_attestation_format,
                OLD.pending_backup_eligible, OLD.pending_at) THEN
                RAISE EXCEPTION 'ELV03: enrollment %: a credential is already pending on it, and '
                                'no other credential registers on the same enrollment; nothing '
                                'was changed', OLD.id
                    USING ERRCODE = 'ELV03',
                          HINT = 'Confirm the pending credential with the anchor, or open a new '
                                 'enrollment.';
            END IF;
            IF NEW.anchor_challenge_state IS NULL THEN
                RAISE EXCEPTION 'ELV03: enrollment %: a stored anchor challenge is never cleared',
                                OLD.id
                    USING ERRCODE = 'ELV03';
            END IF;
        ELSIF NEW.pending_at IS NOT NULL THEN
            -- The pending credential: once, now, over the registration
            -- challenge it answered, on an act enrollment.
            IF NEW.pending_at IS DISTINCT FROM now()
               OR OLD.challenge_state IS NULL
               OR NEW.challenge_state IS DISTINCT FROM OLD.challenge_state
               OR OLD.created_via <> 'confirmed_act'
               OR NEW.anchor_challenge_state IS NOT NULL THEN
                RAISE EXCEPTION 'ELV03: enrollment %: a credential is held pending once, at now(), '
                                'over the stored registration challenge of an act enrollment, '
                                'with no anchor ceremony yet; nothing was changed', OLD.id
                    USING ERRCODE = 'ELV03';
            END IF;
        ELSIF NEW.anchor_challenge_state IS NOT NULL THEN
            RAISE EXCEPTION 'ELV04: enrollment %: no credential is pending, so there is nothing '
                            'for an anchor to confirm', OLD.id
                USING ERRCODE = 'ELV04';
        END IF;
    ELSIF NEW.consumed_at IS DISTINCT FROM now()
          OR NEW.challenge_state IS DISTINCT FROM OLD.challenge_state
          OR (NEW.pending_credential_id, NEW.pending_passkey, NEW.pending_aaguid,
              NEW.pending_attestation_format, NEW.pending_backup_eligible, NEW.pending_at,
              NEW.anchor_challenge_state)
             IS DISTINCT FROM
             (OLD.pending_credential_id, OLD.pending_passkey, OLD.pending_aaguid,
              OLD.pending_attestation_format, OLD.pending_backup_eligible, OLD.pending_at,
              OLD.anchor_challenge_state)
          OR NOT EXISTS (SELECT 1 FROM public.person_authenticators a
                          WHERE a.id = NEW.authenticator_id AND a.enrollment_id = OLD.id
                            AND a.person_agent_id = OLD.person_agent_id
                            AND (OLD.pending_at IS NULL
                                 OR a.credential_id = OLD.pending_credential_id)) THEN
        RAISE EXCEPTION 'ELV03: enrollment % is consumed once, now, by the passkey it admitted '
                        '(its pending credential, when one is pending), and nothing else '
                        'changes with it', OLD.id
            USING ERRCODE = 'ELV03';
    END IF;
    RETURN NEW;
END $$;

-- (d) A passkey on an enrollment with a pending credential is that credential,
-- after an anchor ceremony was started.
CREATE OR REPLACE FUNCTION public.epigraph_person_authenticators_guard_insert_pending()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_en public.passkey_enrollments%ROWTYPE;
BEGIN
    SELECT * INTO v_en FROM public.passkey_enrollments en WHERE en.id = NEW.enrollment_id;
    IF NOT FOUND OR v_en.pending_at IS NULL THEN
        RETURN NEW;  -- 124's guard refused an unknown enrollment
    END IF;
    IF (NEW.credential_id, NEW.passkey, NEW.aaguid, NEW.attestation_format,
        NEW.backup_eligible)
       IS DISTINCT FROM
       (v_en.pending_credential_id, v_en.pending_passkey, v_en.pending_aaguid,
        v_en.pending_attestation_format, v_en.pending_backup_eligible) THEN
        RAISE EXCEPTION 'ELV03: enrollment %: a credential is pending on it, and only that '
                        'credential is admitted on it', NEW.enrollment_id
            USING ERRCODE = 'ELV03';
    END IF;
    IF v_en.anchor_challenge_state IS NULL THEN
        RAISE EXCEPTION 'ELV04: enrollment %: its pending credential is admitted only after its '
                        'anchor confirms it, and no anchor ceremony was started',
                        NEW.enrollment_id
            USING ERRCODE = 'ELV04';
    END IF;
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_person_authenticators_guard_insert_pending()
    FROM PUBLIC;

DROP TRIGGER IF EXISTS person_authenticators_guard_insert_pending
    ON public.person_authenticators;
CREATE TRIGGER person_authenticators_guard_insert_pending
    BEFORE INSERT ON public.person_authenticators
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_person_authenticators_guard_insert_pending();

-- (e) 124's completion, re-stated: never over a pending credential.
CREATE OR REPLACE FUNCTION public.epigraph_complete_passkey_enrollment(
    p_enrollment uuid, p_credential_id bytea, p_passkey jsonb, p_aaguid uuid,
    p_attestation_format text, p_user_verified boolean, p_backup_eligible boolean)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = public, pg_temp AS $$
DECLARE
    v_person  uuid;
    v_label   text;
    v_pending timestamptz;
    v_id      uuid;
BEGIN
    SELECT en.person_agent_id, en.label, en.pending_at INTO v_person, v_label, v_pending
      FROM public.passkey_enrollments en WHERE en.id = p_enrollment;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'ELV04: no enrollment %', p_enrollment
            USING ERRCODE = 'ELV04';
    END IF;
    IF v_pending IS NOT NULL THEN
        RAISE EXCEPTION 'ELV03: enrollment %: a credential is pending on it; it is admitted only '
                        'by its anchor''s confirmation', p_enrollment
            USING ERRCODE = 'ELV03';
    END IF;
    INSERT INTO public.person_authenticators (person_agent_id, credential_id, passkey, aaguid,
                                              attestation_format, user_verified,
                                              backup_eligible, label, enrollment_id)
    VALUES (v_person, p_credential_id, p_passkey, p_aaguid, p_attestation_format,
            p_user_verified, p_backup_eligible, v_label, p_enrollment)
    RETURNING id INTO v_id;
    RETURN v_id;
END $$;

-- (f) The reader of a live enrollment's pending credential.
CREATE OR REPLACE FUNCTION public.epigraph_enrollment_pending(p_enrollment uuid)
RETURNS TABLE (credential_id bytea, passkey jsonb, aaguid uuid, attestation_format text,
               backup_eligible boolean, pending_at timestamptz,
               anchor_challenge_state jsonb, anchor_sign_count bigint)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT en.pending_credential_id, en.pending_passkey, en.pending_aaguid,
           en.pending_attestation_format, en.pending_backup_eligible, en.pending_at,
           en.anchor_challenge_state, k.sign_count
      FROM public.passkey_enrollments en
      LEFT JOIN public.pending_admin_acts a ON a.id = en.act_id
      LEFT JOIN public.person_authenticators k ON k.id = a.authenticator_id
     WHERE en.id = p_enrollment
       AND en.pending_at IS NOT NULL
       AND en.consumed_at IS NULL
       AND pg_catalog.now() < en.expires_at
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_enrollment_pending(uuid) FROM PUBLIC;

-- (g) The two writers; (c) decides.
CREATE OR REPLACE FUNCTION public.epigraph_set_passkey_enrollment_pending(
    p_enrollment uuid, p_credential_id bytea, p_passkey jsonb, p_aaguid uuid,
    p_attestation_format text, p_backup_eligible boolean)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_rows integer := 0;
BEGIN
    IF p_enrollment IS NULL OR p_credential_id IS NULL OR p_passkey IS NULL
       OR p_aaguid IS NULL OR p_attestation_format IS NULL OR p_backup_eligible IS NULL THEN
        RAISE EXCEPTION 'epigraph_set_passkey_enrollment_pending: the enrollment and every '
                        'column of the credential are required'
            USING ERRCODE = '22004';
    END IF;
    IF EXISTS (SELECT 1 FROM public.person_authenticators k
                WHERE k.credential_id = p_credential_id) THEN
        RAISE EXCEPTION 'epigraph_set_passkey_enrollment_pending: this credential is already '
                        'registered'
            USING ERRCODE = '23505',
                  CONSTRAINT = 'person_authenticators_credential_id_key';
    END IF;
    UPDATE public.passkey_enrollments
       SET pending_credential_id = p_credential_id, pending_passkey = p_passkey,
           pending_aaguid = p_aaguid, pending_attestation_format = p_attestation_format,
           pending_backup_eligible = p_backup_eligible, pending_at = pg_catalog.now()
     WHERE id = p_enrollment;
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    IF v_rows = 0 THEN
        RAISE EXCEPTION 'ELV04: no enrollment %', p_enrollment
            USING ERRCODE = 'ELV04';
    END IF;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_set_passkey_enrollment_pending(
    uuid, bytea, jsonb, uuid, text, boolean) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.epigraph_set_enrollment_anchor_challenge(
    p_enrollment uuid, p_state jsonb)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_rows integer := 0;
BEGIN
    IF p_state IS NULL OR pg_catalog.jsonb_typeof(p_state) <> 'object' THEN
        RAISE EXCEPTION 'epigraph_set_enrollment_anchor_challenge: an anchor challenge state '
                        'object is required'
            USING ERRCODE = '22004';
    END IF;
    UPDATE public.passkey_enrollments SET anchor_challenge_state = p_state
     WHERE id = p_enrollment;
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    IF v_rows = 0 THEN
        RAISE EXCEPTION 'ELV04: no enrollment %', p_enrollment
            USING ERRCODE = 'ELV04';
    END IF;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_set_enrollment_anchor_challenge(uuid, jsonb)
    FROM PUBLIC;

-- (h) The admission, from the pending columns, after the anchor confirmed.
CREATE OR REPLACE FUNCTION public.epigraph_admit_pending_passkey_enrollment(
    p_enrollment uuid, p_anchor_counter bigint, p_evidence jsonb, p_anchor_state jsonb)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_en     public.passkey_enrollments%ROWTYPE;
    v_anchor public.person_authenticators%ROWTYPE;
    v_id     uuid;
BEGIN
    IF p_enrollment IS NULL OR p_anchor_counter IS NULL OR p_evidence IS NULL
       OR pg_catalog.jsonb_typeof(p_evidence) <> 'object' OR p_anchor_state IS NULL
       OR pg_catalog.jsonb_typeof(p_anchor_state) <> 'object' THEN
        RAISE EXCEPTION 'epigraph_admit_pending_passkey_enrollment: the enrollment, the anchor''s '
                        'counter, its assertion evidence and the anchor state it was verified '
                        'against (objects) are required'
            USING ERRCODE = '22004';
    END IF;
    IF p_anchor_counter < 0 OR p_anchor_counter > 4294967295 THEN
        RAISE EXCEPTION 'epigraph_admit_pending_passkey_enrollment: a signature counter is '
                        '0..4294967295'
            USING ERRCODE = '22003';
    END IF;
    SELECT * INTO v_en FROM public.passkey_enrollments en
     WHERE en.id = p_enrollment FOR UPDATE;
    IF NOT FOUND OR v_en.consumed_at IS NOT NULL OR pg_catalog.now() >= v_en.expires_at THEN
        RAISE EXCEPTION 'ELV04: enrollment % is not live (unknown, consumed or expired)',
                        p_enrollment
            USING ERRCODE = 'ELV04';
    END IF;
    IF v_en.pending_at IS NULL OR v_en.anchor_challenge_state IS NULL THEN
        RAISE EXCEPTION 'ELV04: enrollment %: no credential is pending, or no anchor ceremony '
                        'was started', p_enrollment
            USING ERRCODE = 'ELV04';
    END IF;
    SELECT k.* INTO v_anchor
      FROM public.pending_admin_acts a
      JOIN public.person_authenticators k ON k.id = a.authenticator_id
     WHERE a.id = v_en.act_id
       FOR UPDATE OF k;
    IF NOT FOUND OR v_anchor.revoked_at IS NOT NULL
       OR v_anchor.person_agent_id IS DISTINCT FROM v_en.person_agent_id THEN
        RAISE EXCEPTION 'ELV04: enrollment %: the passkey that confirmed its act is not a live '
                        'passkey of its person', p_enrollment
            USING ERRCODE = 'ELV04',
                  HINT = 'Propose and confirm a new passkey.register act with a live passkey.';
    END IF;
    IF (p_anchor_counter <> 0 OR v_anchor.sign_count <> 0)
       AND p_anchor_counter <= v_anchor.sign_count THEN
        -- Refused and audited, not raised: a RAISE would roll the audit row
        -- back (125's and 130's confirmations return their refusal the same
        -- way). The credential stays pending and the enrollment live.
        INSERT INTO public.security_events (event_type, agent_id, success, details)
        VALUES ('platform.passkey_counter_regressed', v_anchor.person_agent_id, false,
                pg_catalog.jsonb_build_object(
                    'authenticator_id', v_anchor.id,
                    'person', v_anchor.person_agent_id,
                    'stored_counter', v_anchor.sign_count,
                    'asserted_counter', p_anchor_counter,
                    'enrollment_id', v_en.id,
                    'act_id', v_en.act_id));
        RETURN NULL;
    END IF;
    UPDATE public.person_authenticators
       SET last_used_at = pg_catalog.now(), sign_count = p_anchor_counter
     WHERE id = v_anchor.id;
    INSERT INTO public.person_authenticators (person_agent_id, credential_id, passkey, aaguid,
                                              attestation_format, user_verified,
                                              backup_eligible, label, enrollment_id)
    VALUES (v_en.person_agent_id, v_en.pending_credential_id, v_en.pending_passkey,
            v_en.pending_aaguid, v_en.pending_attestation_format, true,
            v_en.pending_backup_eligible, v_en.label, v_en.id)
    RETURNING id INTO v_id;
    INSERT INTO public.security_events (event_type, agent_id, success, details)
    VALUES ('platform.passkey_anchor_confirmed', v_en.person_agent_id, true,
            pg_catalog.jsonb_build_object(
                'enrollment_id', v_en.id, 'act_id', v_en.act_id,
                'authenticator_id', v_id, 'anchor_authenticator_id', v_anchor.id,
                'credential_id', pg_catalog.encode(v_en.pending_credential_id, 'hex'),
                'anchor_counter', p_anchor_counter, 'evidence', p_evidence,
                'anchor_challenge_state', p_anchor_state,
                'recorded_by', session_user));
    RETURN v_id;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_admit_pending_passkey_enrollment(uuid, bigint, jsonb,
    jsonb) FROM PUBLIC;

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_passkey_enrollments_guard_insert_pending() '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_person_authenticators_guard_insert_pending() '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_enrollment_pending(uuid) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_set_passkey_enrollment_pending(uuid, bytea, '
                'jsonb, uuid, text, boolean) OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_set_enrollment_anchor_challenge(uuid, jsonb) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_admit_pending_passkey_enrollment(uuid, bigint, '
                'jsonb, jsonb) OWNER TO epigraph_maintenance';
        EXECUTE 'GRANT EXECUTE ON FUNCTION '
                'public.epigraph_enrollment_pending(uuid), '
                'public.epigraph_set_passkey_enrollment_pending(uuid, bytea, jsonb, uuid, text, '
                'boolean), '
                'public.epigraph_set_enrollment_anchor_challenge(uuid, jsonb), '
                'public.epigraph_admit_pending_passkey_enrollment(uuid, bigint, jsonb, jsonb) '
                'TO epigraph_maintenance';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION '
                'public.epigraph_enrollment_pending(uuid), '
                'public.epigraph_set_passkey_enrollment_pending(uuid, bytea, jsonb, uuid, text, '
                'boolean), '
                'public.epigraph_set_enrollment_anchor_challenge(uuid, jsonb), '
                'public.epigraph_admit_pending_passkey_enrollment(uuid, bigint, jsonb, jsonb) '
                'TO epigraph_app';
    END IF;
END $$;
