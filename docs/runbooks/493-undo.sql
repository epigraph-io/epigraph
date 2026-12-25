-- Undo migration 493 (external_identifiers_doi_case, backlog 16f30831):
-- restore 429's `epigraph_sync_external_identifiers()` body, which keys a doi
-- id exactly as written, drop the CHECK, and re-derive the `doi` rows of the
-- crosswalk from the `properties.external` each record still carries.
--
-- ROLL THE BINARIES BACK FIRST: a 493 binary looks a DOI up in lower case, so
-- after this it misses every one declared in upper case.
--
-- After the undo two spellings of one DOI are two identities again. A
-- re-introduction is a NEW migration, never a re-run of 493 (its
-- `_sqlx_migrations` row stays), and refuses if two current records of one
-- owner group have come to declare one DOI in different case meanwhile.
--
-- Run on the migration (superuser) DSN, in one transaction. Idempotent.
-- CREATE OR REPLACE keeps the function's owner and ACL. To go further back,
-- run docs/runbooks/429-undo.sql after this.
--
-- PRECONDITIONS, each refused 55000 with nothing changed: row security must not
-- filter what the role reads of the crosswalk, `claims`, `edges` or `papers`,
-- and the live body must be 493's (or already 429's: the undo is idempotent).
BEGIN;
SET LOCAL lock_timeout = '3s';

-- Row security must not filter this session. A filtered role reads part of the
-- crosswalk or none of it, so every check and re-derive below would run over
-- the rows it happens to see.
DO $$
DECLARE
    v_admitted boolean;
BEGIN
    -- The two memberships epigraph_bypass() and epigraph_definer_bypass() ask
    -- for, spelled out: EXECUTE on the second is revoked from PUBLIC.
    v_admitted := COALESCE((
        SELECT pg_catalog.pg_has_role(session_user, r.oid, 'MEMBER')
               OR pg_catalog.pg_has_role(current_user, r.oid, 'MEMBER')
          FROM pg_catalog.pg_roles r WHERE r.rolname = 'epigraph_maintenance'), false);
    IF NOT v_admitted
       AND (pg_catalog.row_security_active('public.external_identifiers')
            OR pg_catalog.row_security_active('public.claims')
            OR pg_catalog.row_security_active('public.edges')
            OR pg_catalog.row_security_active('public.papers')) THEN
        RAISE EXCEPTION '493-undo: row security filters what role % reads of external_identifiers '
                        'or its record tables; nothing was changed', current_user
            USING ERRCODE = '55000',
                  HINT = 'Run as a superuser or a maintenance login.';
    END IF;
END $$;

DO $$
DECLARE
    v_got text;
BEGIN
    SELECT md5(p.prosrc) INTO v_got FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_sync_external_identifiers()');
    IF v_got IS DISTINCT FROM '48e92fa582485344a5e283fdf365123b'
       AND v_got IS DISTINCT FROM 'b46d33f1322e409bef32f264d454bf84' THEN
        RAISE EXCEPTION '493-undo: epigraph_sync_external_identifiers (prosrc md5 %) is neither '
                        '493''s body nor 429''s: a later migration re-stated it. Undo that '
                        'migration first; nothing was changed', v_got
              USING ERRCODE = '55000';
    END IF;
END $$;

LOCK TABLE public.external_identifiers IN ACCESS EXCLUSIVE MODE;

ALTER TABLE public.external_identifiers
    DROP CONSTRAINT IF EXISTS external_identifiers_doi_folded;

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

CREATE TEMP TABLE pg_temp.ext493 ON COMMIT DROP AS
SELECT DISTINCT record_kind, record_id
  FROM public.external_identifiers WHERE scheme = 'doi';

DELETE FROM public.external_identifiers WHERE scheme = 'doi';

INSERT INTO public.external_identifiers
    (record_kind, record_id, scheme, external_id, version, record_group_id, is_current)
SELECT DISTINCT ON (r.record_kind, r.record_id, btrim(el.v ->> 'id'))
       r.record_kind, r.record_id, 'doi', btrim(el.v ->> 'id'),
       NULLIF(btrim(COALESCE(el.v ->> 'version', '')), ''), r.owner_group_id, r.is_current
  FROM (SELECT t.record_kind, t.record_id, c.properties -> 'external' AS ext,
               c.owner_group_id, COALESCE(c.is_current, true) AS is_current
          FROM pg_temp.ext493 t JOIN public.claims c ON c.id = t.record_id
         WHERE t.record_kind = 'claim'
        UNION ALL
        SELECT t.record_kind, t.record_id, e.properties -> 'external',
               e.owner_group_id, e.valid_to IS NULL
          FROM pg_temp.ext493 t JOIN public.edges e ON e.id = t.record_id
         WHERE t.record_kind = 'edge'
        UNION ALL
        SELECT t.record_kind, t.record_id, p.properties -> 'external',
               p.owner_group_id, true
          FROM pg_temp.ext493 t JOIN public.papers p ON p.id = t.record_id
         WHERE t.record_kind = 'paper') r
  CROSS JOIN LATERAL jsonb_array_elements(r.ext) WITH ORDINALITY el(v, n)
 WHERE lower(btrim(el.v ->> 'scheme')) = 'doi'
 ORDER BY r.record_kind, r.record_id, btrim(el.v ->> 'id'), el.n;

DO $$
DECLARE
    v_bad bigint;
BEGIN
    -- Every record whose rows were deleted above must have its rows back. One
    -- without them is a row whose record is gone or no longer declares a DOI.
    SELECT count(*) INTO v_bad FROM pg_temp.ext493 t
     WHERE NOT EXISTS (SELECT 1 FROM public.external_identifiers x
                        WHERE x.record_kind = t.record_kind AND x.record_id = t.record_id
                          AND x.scheme = 'doi');
    IF v_bad > 0 THEN
        RAISE EXCEPTION '493-undo: the DOI rows of % record(s) could not be re-derived: the '
                        'record is gone or no longer declares a DOI; nothing was changed', v_bad
            USING ERRCODE = '55000';
    END IF;
END $$;

COMMIT;
