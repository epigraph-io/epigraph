-- 423: an external-identity crosswalk for claims, edges and papers
-- (backlog 16f30831, native-research-structure K9, part 1: the kinds that
-- exist today).
--
-- ===================================================================
-- 0. WHY THIS FILE EXISTS
-- ===================================================================
--
-- A record imported from another system (a DOI, an ORCID, an at-uri, an
-- accession, a remote EpiGraph id, a nanopub) had nowhere to say so that the
-- database could enforce or look up. An adapter that re-imported a source
-- could not tell "I already hold this" from "this is new", so a re-import
-- duplicated, and nothing resolved an external id back to the record it
-- names.
--
-- K9 declares the shape: a record's `properties.external` is an array of
-- `{scheme, id, version?}`, and one external identity names at most one
-- current record per owner group. A unique index cannot span the elements of
-- a JSONB array, so the index lives in a side table this file keeps in step
-- with `properties.external` by trigger.
--
-- ===================================================================
-- 1. WHAT THIS FILE DOES
-- ===================================================================
--
--   1. `public.external_identifiers`: one row per (record, scheme, id) that a
--      claim's, edge's or paper's `properties.external` declares, carrying
--      the record's `owner_group_id` (as `record_group_id`: a key scope,
--      not a tenancy column) and whether the record is current
--      (a claim: `is_current`; an edge: `valid_to IS NULL`; a paper: always).
--      The unique index `external_identifiers_current_key` is
--      (record_group_id, scheme, external_id) WHERE is_current: one CURRENT
--      record per identity per owner group, of any kind. A retired record
--      keeps its row (is_current false), which is the identity's lineage: a
--      supersession retires the old claim first, which frees the identity
--      for the successor.
--   2. `public.epigraph_sync_external_identifiers()` (SECURITY DEFINER,
--      owned by epigraph_maintenance, 172's path): AFTER INSERT, UPDATE OF
--      properties / owner_group_id / the currency column (on edges, AFTER
--      any UPDATE whose final row changed one of those, because
--      `edges_tenancy` re-stamps owner_group_id on a re-point the statement
--      does not name), and DELETE on the three tables, it replaces the
--      record's rows with what its `properties.external` now says. Every
--      trigger carries a WHEN on `properties ? 'external'`, so a row without
--      the key never calls the function. A malformed entry (not an object, a non-string scheme / id /
--      version, an empty or over-long value, a scheme outside
--      `^[a-z][a-z0-9+.-]{0,63}$` after lower-casing) is refused 22023. A
--      second current record claiming an identity its owner group already
--      holds is refused 23505 with a message naming the identity and not the
--      record that holds it.
--   3. Row security, ENABLEd and FORCEd. A session reads a crosswalk row only
--      while it may read the RECORD: the read policy asks the record's own
--      table, under that table's row security, whether the row is visible.
--      So the crosswalk is never wider than its records, and follows a
--      record's visibility as it changes (no copied visibility to go stale).
--      Writes are the definer's and the maintenance session's only: the
--      application role holds SELECT and nothing else.
--   4. Backfill of rows that already declare `properties.external` (none on
--      a database migrated from empty). An existing conflict (two current
--      records of one owner group holding one identity) refuses the whole
--      migration; a malformed entry is refused the same way. Measure both
--      before the deploy (the deploy notes of 423's migrations/README.md entry).
--
-- NOT here (K9's remaining parts): questions, observations, runs, research
-- requests, artifacts and bundles (those kinds do not exist yet); a
-- per-scheme normalisation (an id is matched exactly as written, after
-- trimming; a DOI's case is significant here).
--
-- Undo: docs/runbooks/423-undo.sql. Deploy order: migrate, then the binary
-- (an older binary never writes `properties.external`, and reads nothing
-- here).

SET LOCAL lock_timeout = '3s';

-- ===================================================================
-- 1. THE TABLE
-- ===================================================================

CREATE TABLE public.external_identifiers (
    record_kind    text        NOT NULL,
    record_id      uuid        NOT NULL,
    scheme         text        NOT NULL,
    external_id    text        NOT NULL,
    version        text,
    record_group_id uuid       NOT NULL,
    is_current     boolean     NOT NULL,
    recorded_at    timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT external_identifiers_pkey
        PRIMARY KEY (record_kind, record_id, scheme, external_id),
    CONSTRAINT external_identifiers_kind
        CHECK (record_kind IN ('claim', 'edge', 'paper')),
    CONSTRAINT external_identifiers_scheme_shape
        CHECK (scheme ~ '^[a-z][a-z0-9+.-]{0,63}$'),
    CONSTRAINT external_identifiers_id_shape
        CHECK (char_length(external_id) BETWEEN 1 AND 2048
               AND external_id = btrim(external_id)),
    CONSTRAINT external_identifiers_version_shape
        CHECK (version IS NULL OR char_length(version) BETWEEN 1 AND 256)
);

COMMENT ON TABLE public.external_identifiers IS
    'Migration 423 (K9): the crosswalk of properties.external on claims, edges and papers. '
    'Written only by epigraph_sync_external_identifiers(); a row is readable exactly while '
    'its record is. One current record per (record_group_id, scheme, external_id).';

CREATE UNIQUE INDEX external_identifiers_current_key
    ON public.external_identifiers (record_group_id, scheme, external_id)
    WHERE is_current;

CREATE INDEX external_identifiers_lookup
    ON public.external_identifiers (scheme, external_id);

-- ===================================================================
-- 2. THE SYNC TRIGGER
-- ===================================================================

CREATE FUNCTION public.epigraph_sync_external_identifiers() RETURNS trigger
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

REVOKE EXECUTE ON FUNCTION public.epigraph_sync_external_identifiers() FROM PUBLIC;

CREATE TRIGGER claims_external_identifiers_ins
    AFTER INSERT ON public.claims
    FOR EACH ROW WHEN (NEW.properties ? 'external')
    EXECUTE FUNCTION public.epigraph_sync_external_identifiers('claim');
CREATE TRIGGER claims_external_identifiers_upd
    AFTER UPDATE OF properties, owner_group_id, is_current ON public.claims
    FOR EACH ROW WHEN (OLD.properties ? 'external' OR NEW.properties ? 'external')
    EXECUTE FUNCTION public.epigraph_sync_external_identifiers('claim');
CREATE TRIGGER claims_external_identifiers_del
    AFTER DELETE ON public.claims
    FOR EACH ROW WHEN (OLD.properties ? 'external')
    EXECUTE FUNCTION public.epigraph_sync_external_identifiers('claim');

CREATE TRIGGER edges_external_identifiers_ins
    AFTER INSERT ON public.edges
    FOR EACH ROW WHEN (NEW.properties ? 'external')
    EXECUTE FUNCTION public.epigraph_sync_external_identifiers('edge');
-- No column list on edges: `edges_tenancy` (BEFORE UPDATE OF source_id,
-- target_id) re-stamps owner_group_id when an edge is re-pointed, and an
-- UPDATE OF list fires only for columns the statement's SET names. The WHEN
-- reads the final row, so it sees that rewrite.
CREATE TRIGGER edges_external_identifiers_upd
    AFTER UPDATE ON public.edges
    FOR EACH ROW WHEN ((OLD.properties ? 'external' OR NEW.properties ? 'external')
        AND (OLD.properties -> 'external' IS DISTINCT FROM NEW.properties -> 'external'
             OR OLD.owner_group_id IS DISTINCT FROM NEW.owner_group_id
             OR OLD.valid_to IS DISTINCT FROM NEW.valid_to))
    EXECUTE FUNCTION public.epigraph_sync_external_identifiers('edge');
CREATE TRIGGER edges_external_identifiers_del
    AFTER DELETE ON public.edges
    FOR EACH ROW WHEN (OLD.properties ? 'external')
    EXECUTE FUNCTION public.epigraph_sync_external_identifiers('edge');

CREATE TRIGGER papers_external_identifiers_ins
    AFTER INSERT ON public.papers
    FOR EACH ROW WHEN (NEW.properties ? 'external')
    EXECUTE FUNCTION public.epigraph_sync_external_identifiers('paper');
CREATE TRIGGER papers_external_identifiers_upd
    AFTER UPDATE OF properties, owner_group_id ON public.papers
    FOR EACH ROW WHEN (OLD.properties ? 'external' OR NEW.properties ? 'external')
    EXECUTE FUNCTION public.epigraph_sync_external_identifiers('paper');
CREATE TRIGGER papers_external_identifiers_del
    AFTER DELETE ON public.papers
    FOR EACH ROW WHEN (OLD.properties ? 'external')
    EXECUTE FUNCTION public.epigraph_sync_external_identifiers('paper');

-- ===================================================================
-- 3. ROW SECURITY AND GRANTS
-- ===================================================================

ALTER TABLE public.external_identifiers ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.external_identifiers FORCE ROW LEVEL SECURITY;

-- The record's own table decides, under its own row security: the subquery
-- runs as the session, so a claim, edge or paper the session cannot read
-- hides its crosswalk rows too (elevated reads included, through the record
-- tables' elevated arms).
CREATE POLICY external_identifiers_read ON public.external_identifiers
    AS PERMISSIVE FOR SELECT TO PUBLIC
    USING (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR CASE record_kind
               WHEN 'claim' THEN EXISTS (SELECT 1 FROM public.claims c WHERE c.id = record_id)
               WHEN 'edge' THEN EXISTS (SELECT 1 FROM public.edges e WHERE e.id = record_id)
               WHEN 'paper' THEN EXISTS (SELECT 1 FROM public.papers p WHERE p.id = record_id)
               ELSE false
           END);

CREATE POLICY external_identifiers_maintenance_write ON public.external_identifiers
    AS PERMISSIVE FOR ALL TO PUBLIC
    USING ((SELECT public.epigraph_bypass()) OR (SELECT public.epigraph_definer_bypass()))
    WITH CHECK ((SELECT public.epigraph_bypass()) OR (SELECT public.epigraph_definer_bypass()));

REVOKE ALL ON public.external_identifiers FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'REVOKE ALL ON public.external_identifiers FROM epigraph_app';
        EXECUTE 'GRANT SELECT ON public.external_identifiers TO epigraph_app';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_app absent; 423''s '
                     'external_identifiers is reachable by its owner only.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'REVOKE ALL ON public.external_identifiers FROM epigraph_maintenance';
        EXECUTE 'GRANT SELECT, INSERT, DELETE ON public.external_identifiers '
                'TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_sync_external_identifiers() '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; 423''s '
                     'sync trigger stays owned by the migrator.';
    END IF;
END $$;

-- ===================================================================
-- 4. BACKFILL
-- ===================================================================
--
-- After the triggers exist (their lock on each table holds off a concurrent
-- write until COMMIT, so no write falls between the backfill and the
-- trigger). A no-op UPDATE would fire every other UPDATE trigger on the
-- three tables, so the existing declarations are copied set-based instead,
-- under the same validation as the trigger's.

DO $$
DECLARE
    v_bad bigint;
BEGIN
    CREATE TEMP TABLE pg_temp.ext423 ON COMMIT DROP AS
    SELECT 'claim'::text AS record_kind, c.id AS record_id, c.properties -> 'external' AS ext,
           c.owner_group_id, COALESCE(c.is_current, true) AS is_current
      FROM public.claims c WHERE c.properties ? 'external'
    UNION ALL
    SELECT 'edge', e.id, e.properties -> 'external', e.owner_group_id, e.valid_to IS NULL
      FROM public.edges e WHERE e.properties ? 'external'
    UNION ALL
    SELECT 'paper', p.id, p.properties -> 'external', p.owner_group_id, true
      FROM public.papers p WHERE p.properties ? 'external';

    SELECT count(*) INTO v_bad
      FROM pg_temp.ext423 x
     WHERE x.ext <> 'null'::jsonb
       AND (jsonb_typeof(x.ext) <> 'array'
            OR EXISTS (
                SELECT 1 FROM jsonb_array_elements(x.ext) el(v)
                 WHERE jsonb_typeof(el.v) IS DISTINCT FROM 'object'
                    OR jsonb_typeof(el.v -> 'scheme') IS DISTINCT FROM 'string'
                    OR jsonb_typeof(el.v -> 'id') IS DISTINCT FROM 'string'
                    OR COALESCE(jsonb_typeof(el.v -> 'version'), 'null') NOT IN ('string', 'null')
                    OR lower(btrim(el.v ->> 'scheme')) !~ '^[a-z][a-z0-9+.-]{0,63}$'
                    OR char_length(btrim(el.v ->> 'id')) NOT BETWEEN 1 AND 2048
                    OR char_length(btrim(COALESCE(el.v ->> 'version', ''))) > 256));
    IF v_bad > 0 THEN
        RAISE EXCEPTION '423: % existing record(s) carry a malformed properties.external', v_bad
            USING ERRCODE = '22023',
                  HINT = 'Correct or remove those properties.external values, then re-run.';
    END IF;

    INSERT INTO public.external_identifiers
        (record_kind, record_id, scheme, external_id, version, record_group_id, is_current)
    SELECT DISTINCT ON (x.record_kind, x.record_id, lower(btrim(el.v ->> 'scheme')),
                        btrim(el.v ->> 'id'))
           x.record_kind, x.record_id, lower(btrim(el.v ->> 'scheme')), btrim(el.v ->> 'id'),
           NULLIF(btrim(COALESCE(el.v ->> 'version', '')), ''), x.owner_group_id, x.is_current
      FROM pg_temp.ext423 x
      CROSS JOIN LATERAL jsonb_array_elements(x.ext) el(v)
     WHERE x.ext <> 'null'::jsonb;
END $$;
