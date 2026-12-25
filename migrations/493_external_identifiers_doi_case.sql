-- 493: a DOI is one external identity whatever its letter case (backlog
-- 16f30831, K9).
--
-- ===================================================================
-- 0. WHY THIS FILE EXISTS
-- ===================================================================
--
-- DOI names are case-insensitive: `10.1000/ABC` and `10.1000/abc` are one
-- document. 423's crosswalk keyed `properties.external` ids exactly as
-- written, so one source spelling a DOI two ways was two identities: a
-- lookup by the other spelling found nothing, and a re-import under it was a
-- new record instead of a no-op.
--
-- ===================================================================
-- 1. WHAT THIS FILE DOES
-- ===================================================================
--
--   * Re-states `epigraph_sync_external_identifiers()` (429's body) with one
--     step more: an id of scheme `doi` is lower-cased (ASCII letters only)
--     before it is keyed. Other schemes stay case-exact: their ids may differ
--     by case alone (an at-uri, a nanopub code).
--   * Re-derives the crosswalk rows of every record holding a `doi` row that
--     is not folded, from the `properties.external` the record still carries.
--     A record that declares one DOI in two spellings keeps one row, the first
--     entry's, as the trigger would write it.
--   * Adds CHECK `external_identifiers_doi_folded`, so no path stores an
--     unfolded one again.
--
-- `properties.external` is not rewritten on any record: it keeps the
-- source's spelling.
--
-- REFUSALS (nothing is changed):
--   * 55000 when row security filters what the migrating role reads of the
--     crosswalk, `claims`, `edges` or `papers` (apply as a superuser or a
--     maintenance login);
--   * 55000 when the live body is not 429's;
--   * 23505 when two CURRENT records of one owner group declare one DOI in
--     different letter case. Which of them keeps the identity is a decision
--     about records, not about this index. The refusal gives the number of
--     such DOIs; to list them:
--       SELECT record_group_id, lower(external_id COLLATE "C") AS doi,
--              array_agg(record_kind || ':' || record_id) AS records
--         FROM external_identifiers WHERE scheme = 'doi' AND is_current
--        GROUP BY 1, 2 HAVING count(*) > 1;
--     Remove the declaration from all but one of each, then re-run;
--   * 55000 when a record's rows cannot be re-derived: the crosswalk held a
--     row whose record is gone or no longer declares a DOI.
--
-- Locks: ACCESS EXCLUSIVE on `external_identifiers` from the start (writers
-- of declaring records and external-id lookups wait), held for the re-derive,
-- which reads only records that hold an unfolded doi row.
--
-- Undo: docs/runbooks/493-undo.sql (before 429-undo.sql, which refuses this
-- body). Deploy order: migrate, then the binaries at once. A binary built
-- before this file looks a DOI up as the caller typed it, so in between an
-- upper-case spelling finds nothing; a binary built with it against a
-- database without it misses DOIs stored in upper case.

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
        RAISE EXCEPTION '493: row security filters what role % reads of external_identifiers '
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
    IF v_got IS DISTINCT FROM 'b46d33f1322e409bef32f264d454bf84' THEN
        RAISE EXCEPTION '493: epigraph_sync_external_identifiers (prosrc md5 %) is not '
                        '429''s body: a re-statement was applied in between. Re-base 493 '
                        'on it; nothing was changed', v_got
              USING ERRCODE = '55000';
    END IF;
END $$;

LOCK TABLE public.external_identifiers IN ACCESS EXCLUSIVE MODE;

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
        -- 493: DOI names are case-insensitive (ISO 26324), so a doi id is
        -- keyed on its ASCII-lower-cased form. COLLATE "C" folds ASCII only,
        -- as the readers' `ExternalRef::new` does. Every other scheme is keyed
        -- as written, and properties.external itself is never rewritten.
        IF v_scheme = 'doi' THEN
            v_id := lower(v_id COLLATE "C");
        END IF;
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
    'Migrations 423, 429 and 493: keeps public.external_identifiers equal to '
    'properties.external of the claim, edge or paper the trigger fires on (TG_ARGV[0] is the '
    'kind), a doi id lower-cased (493); refuses 42501 under an owner the crosswalk''s row '
    'security does not admit (429).';

DO $$
DECLARE
    v_bad bigint;
BEGIN
    SELECT count(*) INTO v_bad FROM (
        SELECT 1 FROM public.external_identifiers
         WHERE scheme = 'doi' AND is_current
         GROUP BY record_group_id, lower(external_id COLLATE "C")
        HAVING count(DISTINCT (record_kind, record_id)) > 1) dup;
    IF v_bad > 0 THEN
        RAISE EXCEPTION '493: % DOI(s) are declared by more than one current record of one '
                        'owner group in different letter case; nothing was changed', v_bad
            USING ERRCODE = '23505',
                  HINT = 'List them with the query in this file''s header and remove the '
                         'declaration from all but one record of each, then re-run.';
    END IF;

    CREATE TEMP TABLE pg_temp.ext493 ON COMMIT DROP AS
    SELECT DISTINCT x.record_kind, x.record_id
      FROM public.external_identifiers x
     WHERE x.scheme = 'doi' AND x.external_id <> lower(x.external_id COLLATE "C");

    DELETE FROM public.external_identifiers x
     USING pg_temp.ext493 t
     WHERE x.record_kind = t.record_kind AND x.record_id = t.record_id AND x.scheme = 'doi';

    INSERT INTO public.external_identifiers
        (record_kind, record_id, scheme, external_id, version, record_group_id, is_current)
    SELECT DISTINCT ON (r.record_kind, r.record_id, lower(btrim(el.v ->> 'id') COLLATE "C"))
           r.record_kind, r.record_id, 'doi', lower(btrim(el.v ->> 'id') COLLATE "C"),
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
     ORDER BY r.record_kind, r.record_id, lower(btrim(el.v ->> 'id') COLLATE "C"), el.n;

    -- Every record whose rows were deleted above must have its rows back. One
    -- without them is a row whose record is gone or no longer declares a DOI.
    SELECT count(*) INTO v_bad FROM pg_temp.ext493 t
     WHERE NOT EXISTS (SELECT 1 FROM public.external_identifiers x
                        WHERE x.record_kind = t.record_kind AND x.record_id = t.record_id
                          AND x.scheme = 'doi');
    IF v_bad > 0 THEN
        RAISE EXCEPTION '493: the DOI rows of % record(s) could not be re-derived: the record '
                        'is gone or no longer declares a DOI; nothing was changed', v_bad
            USING ERRCODE = '55000';
    END IF;
END $$;

ALTER TABLE public.external_identifiers
    ADD CONSTRAINT external_identifiers_doi_folded
    CHECK (scheme <> 'doi' OR external_id = lower(external_id COLLATE "C"));
