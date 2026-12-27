-- 519: the provenance ledger's guard admits the sealed form of a sealed
-- record's rows, and its restoration, and records each such change.
--
-- ===================================================================
-- 1. WHY
-- ===================================================================
--
-- A seal covers the rows `provenance_log` keeps about the claim and about its
-- sealed evidence: their `patch_payload` (the values a patch changed) and
-- `content_hash` travel in the claim's ciphertext, the row keeps a placeholder
-- of each, and an unseal puts both back
-- (`epigraph_db::repos::seal_ledger`). 421's trigger function refuses every
-- UPDATE of those two columns, so this file re-states it with exactly that
-- pair of changes admitted.
--
-- ===================================================================
-- 2. THE RULE
-- ===================================================================
--
-- `epigraph_provenance_log_append_only()` keeps 421's rules: no DELETE, and an
-- UPDATE that touches only the tenancy columns passes. One more UPDATE passes,
-- when ALL of these hold:
--
--   (a) nothing but `patch_payload` and `content_hash` changes;
--   (b) the record is sealed now: a `claim` row whose claim has a
--       `claim_encryption` row, or an `evidence` row whose evidence has an
--       `evidence_encryption` row;
--   (c) a row with a payload keeps one and a row without keeps none (457's
--       follow function reads which rows have one);
--   (d) either the new row or the old one is in SEALED FORM.
--
-- The sealed form of row `id` is `content_hash` = SHA-256 of
-- '[sealed:x' || <id without hyphens> || ']' and `patch_payload` NULL or the
-- JSON string "[sealed]". It is a function of the row's id alone.
--
-- Who, when and what kind of act (`submitted_by`, `principal_id`, `token_jti`,
-- `action`, `created_at`, ...) never change. UPDATE on the table stays with
-- the maintenance session (421's policy); this file grants nothing.
--
-- Every change admitted under (a)-(d) writes one `security_events` row in the
-- same transaction, `provenance_log.sealed_form`: the ledger row's id, its
-- record, whether it was `sealed` or `restored`, and the database role. It
-- holds neither a payload nor a digest. No event is changed or
-- deleted (082).
--
-- No row is INSERTED in its sealed form: the trigger
-- `provenance_log_not_sealed_at_insert` refuses it (P0001), so a row in that
-- form got there by a change recorded as above. (A data-only reload of a dump taken while
-- claims are sealed needs `--disable-triggers`.)
--
-- That a restored value is the one the seal took is checked by the unseal, not
-- here: the values return with the server's signature over them
-- (`epigraph_db::repos::seal_ledger::verify_carried_conn`).
--
-- ===================================================================
-- 3. DEPLOY
-- ===================================================================
--
-- ORDER: BEFORE the binaries built with it. Such a binary on a database below
-- 519 fails the seal of a claim that has ledger rows (P0001) and writes
-- nothing. An older binary runs unchanged on a migrated database, but do not
-- unseal with an older one a claim that a newer one sealed.
--
-- PRECONDITION: the live body is 421's (md5 of prosrc), else this refuses
-- 55000 and changes nothing. CREATE OR REPLACE keeps the function's owner,
-- its ACL and 421's trigger. No row is read or changed.
--
-- LOCK: CREATE TRIGGER takes SHARE ROW EXCLUSIVE on `provenance_log`, which
-- stops ledger writers, not readers, until this commits. `lock_timeout` is 3s:
-- a longer wait ends in 55P03 with nothing changed; run it again.
--
-- UNDO: unseal the sealed claims with a binary built with 519, then roll the
-- binary back, then docs/runbooks/519-undo.sql, then 421's.
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_got text;
BEGIN
    SELECT md5(p.prosrc) INTO v_got FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_provenance_log_append_only()');
    IF v_got IS DISTINCT FROM '245fcedf9fc0145e0c598338d1e7b034' THEN
        RAISE EXCEPTION '519: epigraph_provenance_log_append_only (prosrc md5 %) is not 421''s '
                        'body: a re-statement was applied in between. Re-base 519 on it; '
                        'nothing was changed', v_got
              USING ERRCODE = '55000';
    END IF;
END $$;

CREATE OR REPLACE FUNCTION public.epigraph_provenance_log_append_only() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_mark   bytea;    -- the sealed form's content_hash for this row
    v_sealed boolean;  -- the row's record is sealed now
    v_into   boolean;  -- the new row is in the sealed form
    v_out    boolean;  -- the old row is in the sealed form
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.content_hash = sha256(convert_to(
               '[sealed:x' || replace(NEW.id::text, '-', '') || ']', 'UTF8')) THEN
            RAISE EXCEPTION 'provenance_log: a row is not inserted in its sealed form; '
                            'only a seal puts one in it (migration 519)'
                USING ERRCODE = 'P0001';
        END IF;
        RETURN NEW;
    END IF;
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'provenance_log is append-only: DELETE is prohibited'
            USING ERRCODE = 'P0001';
    END IF;
    IF (to_jsonb(NEW) - ARRAY['owner_group_id', 'visibility', 'co_owner_group_id',
                              'tenancy_basis'])
       IS NOT DISTINCT FROM
       (to_jsonb(OLD) - ARRAY['owner_group_id', 'visibility', 'co_owner_group_id',
                              'tenancy_basis']) THEN
        RETURN NEW;
    END IF;

    -- 519: into, or out of, the sealed form of a sealed record's row.
    IF (to_jsonb(NEW) - ARRAY['patch_payload', 'content_hash'])
       IS NOT DISTINCT FROM
       (to_jsonb(OLD) - ARRAY['patch_payload', 'content_hash'])
       AND (NEW.patch_payload IS NULL) = (OLD.patch_payload IS NULL) THEN
        v_mark := sha256(convert_to('[sealed:x' || replace(OLD.id::text, '-', '') || ']',
                                    'UTF8'));
        v_sealed := CASE OLD.record_type
            WHEN 'claim' THEN EXISTS (SELECT 1 FROM public.claim_encryption ce
                                       WHERE ce.claim_id = OLD.record_id)
            WHEN 'evidence' THEN EXISTS (SELECT 1 FROM public.evidence_encryption ee
                                          WHERE ee.evidence_id = OLD.record_id)
            ELSE false
        END;
        v_into := NEW.content_hash = v_mark
                  AND COALESCE(NEW.patch_payload, '"[sealed]"'::jsonb) = '"[sealed]"'::jsonb;
        v_out := OLD.content_hash = v_mark
                 AND COALESCE(OLD.patch_payload, '"[sealed]"'::jsonb) = '"[sealed]"'::jsonb;
        IF v_sealed AND (v_into OR v_out) THEN
            INSERT INTO public.security_events (event_type, success, details)
            VALUES ('provenance_log.sealed_form', true, jsonb_build_object(
                        'provenance_log_id', OLD.id,
                        'record_type',       OLD.record_type,
                        'record_id',         OLD.record_id,
                        'change',            CASE WHEN v_into THEN 'sealed' ELSE 'restored' END,
                        'database_role',     session_user,
                        'migration',         519));
            RETURN NEW;
        END IF;
    END IF;

    RAISE EXCEPTION 'provenance_log is append-only: an UPDATE may change only the '
                    'tenancy columns (migration 421), or the payload and digest of a '
                    'sealed record''s row to or from their sealed form (migration 519)'
        USING ERRCODE = 'P0001';
END $$;

COMMENT ON FUNCTION public.epigraph_provenance_log_append_only() IS
    'Migrations 421 and 519: provenance_log admits no DELETE, and an UPDATE only of the tenancy '
    'columns, or of patch_payload and content_hash to or from the sealed form while the row''s '
    'claim or evidence is sealed, which it records in security_events; and no INSERT of a row '
    'in that form.';

CREATE TRIGGER provenance_log_not_sealed_at_insert
    BEFORE INSERT ON public.provenance_log
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_provenance_log_append_only();
