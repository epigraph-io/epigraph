-- 429: the external-identity crosswalk's sync trigger refuses to run under
-- an owner the crosswalk's row security does not admit (backlog 8d65c171).
--
-- ===================================================================
-- 0. WHY THIS FILE EXISTS
-- ===================================================================
--
-- 423's `epigraph_sync_external_identifiers()` (SECURITY DEFINER, owned by
-- epigraph_maintenance) keeps `external_identifiers` equal to a record's
-- `properties.external`. The table is FORCEd, and its only write policy
-- admits `epigraph_bypass()` or `epigraph_definer_bypass()`. When the
-- function is owned by a role that is not a member of epigraph_maintenance
-- (a tenancy backfill re-own under the wrong owner, a restore that lost the
-- role), the two halves fail differently:
--
--   * the INSERT half is refused 42501 (the write policy's WITH CHECK, or
--     no INSERT grant): loud;
--   * the DELETE half matches no row, because row security hides every row
--     from the owner, and raises nothing. A record DELETEd under such an
--     owner, or UPDATEd so that it no longer declares `properties.external`
--     (removed, `null`, `[]`), commits with its crosswalk rows left behind.
--     They keep the identity's key in the owner group, so once the owner is
--     corrected a new import of that identity is refused 23505 until someone
--     removes them by hand.
--
-- ===================================================================
-- 1. WHAT THIS FILE DOES
-- ===================================================================
--
-- Re-states 423's function with one guard before any branch: when row
-- security applies to the owner on `external_identifiers` (it does not for a
-- superuser or a BYPASSRLS owner; a cluster without epigraph_maintenance
-- keeps the superuser migrator as owner, 423's NOTICE path) and neither
-- `epigraph_bypass()` nor `epigraph_definer_bypass()` admits the session,
-- the trigger refuses 42501 naming the function and its owner, never the
-- record. That is exactly the condition under which the write policy would
-- hide the record's rows, so the guard changes nothing for an owner the
-- policy admits, and turns the silent DELETE into a refusal of the whole
-- statement. Every other line of the body is 423's.
--
-- Not a row-count check (comparing the DELETE's row count with what
-- `OLD.properties.external` declares): a crosswalk that legitimately lacks
-- a row (a write made with triggers disabled) would then refuse a correct
-- delete, and the count would have to repeat the trigger's normalisation.
--
-- Precondition: the live body is 423's (md5 of prosrc), else this refuses
-- 55000 and changes nothing, so a re-statement applied in between is never
-- silently reverted. CREATE OR REPLACE keeps the function's owner and ACL.
--
-- Undo: docs/runbooks/429-undo.sql (restores 423's body). Deploy order:
-- migrate, then any binary (no binary reads anything this file changes).

SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_got text;
BEGIN
    SELECT md5(p.prosrc) INTO v_got FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_sync_external_identifiers()');
    IF v_got IS DISTINCT FROM 'e54ca8aa5640f90503748884f4a35aad' THEN
        RAISE EXCEPTION '429: epigraph_sync_external_identifiers (prosrc md5 %) is not '
                        '423''s body: a re-statement was applied in between. Re-base 429 '
                        'on it; nothing was changed', v_got
              USING ERRCODE = '55000';
    END IF;
END $$;

CREATE OR REPLACE FUNCTION public.epigraph_sync_external_identifiers() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_kind    text := TG_ARGV[0];
    v_ext     jsonb;
    v_el      jsonb;
    v_current boolean;
    v_scheme  text;
    v_id      text;
    v_version text;
BEGIN
    -- 429: under an owner the crosswalk's write policy does not admit, the
    -- DELETE below would match no row and raise nothing, leaving a deleted
    -- record's rows behind. Refuse instead. Nested so that a superuser or
    -- BYPASSRLS owner (row security inactive) never evaluates the helpers.
    IF pg_catalog.row_security_active('public.external_identifiers') THEN
        IF NOT ((SELECT public.epigraph_bypass())
                OR (SELECT public.epigraph_definer_bypass())) THEN
            RAISE EXCEPTION 'epigraph_sync_external_identifiers: its owner % is not admitted '
                            'by the row security of external_identifiers, so it cannot keep '
                            'the crosswalk in step', current_user
                USING ERRCODE = '42501',
                      HINT = 'Re-own the function to epigraph_maintenance; tenancy-backfill '
                             'verify reports a definer with a non-member owner.';
        END IF;
    END IF;

    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        DELETE FROM public.external_identifiers
         WHERE record_kind = v_kind AND record_id = OLD.id;
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN NULL;
    END IF;

    v_ext := NEW.properties -> 'external';
    IF v_ext IS NULL OR v_ext = 'null'::jsonb THEN
        RETURN NULL;
    END IF;
    IF jsonb_typeof(v_ext) <> 'array' THEN
        RAISE EXCEPTION 'properties.external must be an array of {scheme, id, version?}'
            USING ERRCODE = '22023';
    END IF;

    -- One statement per kind: NEW has only its own table's columns.
    IF v_kind = 'claim' THEN
        v_current := COALESCE(NEW.is_current, true);
    ELSIF v_kind = 'edge' THEN
        v_current := NEW.valid_to IS NULL;
    ELSE
        v_current := true;
    END IF;

    FOR v_el IN SELECT value FROM jsonb_array_elements(v_ext) LOOP
        IF jsonb_typeof(v_el) IS DISTINCT FROM 'object'
           OR jsonb_typeof(v_el -> 'scheme') IS DISTINCT FROM 'string'
           OR jsonb_typeof(v_el -> 'id') IS DISTINCT FROM 'string'
           OR COALESCE(jsonb_typeof(v_el -> 'version'), 'null') NOT IN ('string', 'null') THEN
            RAISE EXCEPTION 'properties.external entries are {scheme, id, version?} with string values'
                USING ERRCODE = '22023';
        END IF;
        v_scheme := lower(btrim(v_el ->> 'scheme'));
        v_id := btrim(v_el ->> 'id');
        v_version := NULLIF(btrim(COALESCE(v_el ->> 'version', '')), '');
        IF v_scheme !~ '^[a-z][a-z0-9+.-]{0,63}$'
           OR char_length(v_id) NOT BETWEEN 1 AND 2048
           OR char_length(COALESCE(v_version, '')) > 256 THEN
            RAISE EXCEPTION 'properties.external entry has a malformed scheme, id or version'
                USING ERRCODE = '22023',
                      HINT = 'scheme: a letter then up to 63 of [a-z0-9+.-]; id: 1 to 2048 '
                             'characters; version: at most 256.';
        END IF;
        BEGIN
            INSERT INTO public.external_identifiers
                (record_kind, record_id, scheme, external_id, version, record_group_id, is_current)
            VALUES (v_kind, NEW.id, v_scheme, v_id, v_version, NEW.owner_group_id, v_current)
            ON CONFLICT (record_kind, record_id, scheme, external_id) DO NOTHING;
        EXCEPTION WHEN unique_violation THEN
            -- Names the identity the writer supplied, never the record that
            -- holds it (which the writer may not be able to read).
            RAISE EXCEPTION 'external identity %:% already names a current record of this owner group',
                v_scheme, v_id
                USING ERRCODE = '23505';
        END;
    END LOOP;
    RETURN NULL;
END;
$$;

COMMENT ON FUNCTION public.epigraph_sync_external_identifiers() IS
    'Migrations 423 and 429: keeps public.external_identifiers equal to properties.external '
    'of the claim, edge or paper the trigger fires on (TG_ARGV[0] is the kind); refuses 42501 '
    'under an owner the crosswalk''s row security does not admit (429).';
