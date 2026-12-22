-- Undo migration 429 (external_identifiers_definer_guard, backlog 8d65c171):
-- restore 423's `epigraph_sync_external_identifiers()` body, without the guard
-- that refuses 42501 under an owner the crosswalk's row security does not
-- admit.
--
-- After the undo a record deleted under such an owner (or updated so that it
-- no longer declares `properties.external`) again commits with its crosswalk
-- rows left behind, silently (423's behaviour). No binary depends on 429, so
-- none needs a rollback first.
--
-- Run on the migration (superuser) DSN, in one transaction. Idempotent.
-- CREATE OR REPLACE keeps the function's owner and ACL. 429's
-- `_sqlx_migrations` row stays; re-introducing the guard is a NEW migration,
-- never a re-run of 429. To take 423 out as well, run docs/runbooks/423-undo.sql
-- after this (it drops the function whatever its body).
--
-- PRECONDITION: the live body must be 429's (or already 423's: the undo is
-- idempotent), else this refuses 55000 and changes nothing. A later migration
-- that re-states the function is undone first, so this never silently
-- reverts it.
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_got text;
BEGIN
    SELECT md5(p.prosrc) INTO v_got FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_sync_external_identifiers()');
    IF v_got IS DISTINCT FROM 'b46d33f1322e409bef32f264d454bf84'
       AND v_got IS DISTINCT FROM 'e54ca8aa5640f90503748884f4a35aad' THEN
        RAISE EXCEPTION '429-undo: epigraph_sync_external_identifiers (prosrc md5 %) is neither '
                        '429''s body nor 423''s: a later migration re-stated it. Undo that '
                        'migration first; nothing was changed', v_got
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
    'Migration 423: keeps public.external_identifiers equal to properties.external of the '
    'claim, edge or paper the trigger fires on (TG_ARGV[0] is the kind).';

COMMIT;
