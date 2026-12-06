-- ===================================================================
-- 403-undo.sql: take migration 403 (the ten parked Praxis tables dropped;
-- backlog 79c0fb86) back out, as a superuser on the migration DSN.
--
-- READ FIRST. 403 did not create these tables and neither does any file in
-- this repository: the separate Praxis service's own migrations created them,
-- and their deployed shape also carries what this database added on top
-- (166's `role_agent_write_check` trigger, owners, grants). So this undo
-- cannot re-create them from a file here. It restores two things the
-- operator kept BEFORE 403 ran, then this file VERIFIES the result:
--
--   * a schema-only dump of the ten tables, taken right before applying 403:
--       pg_dump --schema-only --table=public.praxis_access_log \
--         --table=public.praxis_agent_affiliations --table=public.praxis_claims \
--         --table=public.praxis_compliance_requirements \
--         --table=public.praxis_conflict_scans \
--         --table=public.praxis_corroboration_targets \
--         --table=public.praxis_counterfactuals --table=public.praxis_departments \
--         --table=public.praxis_interviews --table=public.praxis_surfaced_topics \
--         <dsn> > praxis-schema.sql
--   * the offline row archive: one JSON-lines file per table, one
--     `row_to_json` object per line, with a row count per table (the counts
--     403 checked).
--
-- No binary rollback is needed: no code in this repository names the tables.
--
-- STEPS (stop on the first error):
--
--   1. Check that none of the ten exists (`\dt public.praxis_*` is empty).
--   2. psql -v ON_ERROR_STOP=1 -1 -f praxis-schema.sql <dsn>
--   3. Load the rows, parents first: praxis_departments,
--      praxis_surfaced_topics, praxis_claims, praxis_interviews,
--      praxis_compliance_requirements, praxis_access_log,
--      praxis_agent_affiliations, praxis_corroboration_targets,
--      praxis_counterfactuals, praxis_conflict_scans. Per table, load each
--      file as raw lines (CSV with delimiter and quote set to bytes that never
--      occur in JSON, so `\copy` does not unescape the backslashes of the
--      JSON text) and insert them by record:
--
--        CREATE TEMP TABLE praxis_restore_lines (line text);
--        \copy praxis_restore_lines FROM '<table>.jsonl' WITH (FORMAT csv, DELIMITER E'\x01', QUOTE E'\x02')
--        INSERT INTO public.<table>
--             SELECT r.* FROM praxis_restore_lines l,
--                  LATERAL json_populate_record(NULL::public.<table>, l.line::json) r;
--        TRUNCATE praxis_restore_lines;
--
--      `praxis_claims.parent_claim_id` refers to `praxis_claims` itself: one
--      INSERT per table loads parents and children together, and the foreign
--      key is checked at the end of the statement. A row whose outward key
--      (`claims`, `agents`) no longer resolves fails the INSERT; decide on it
--      before going on.
--   4. Run THIS FILE. It refuses (55000) unless all ten tables exist and
--      each holds the archived count, so a partial restore is reported.
--
-- WHAT IT LEAVES: 403's `_sqlx_migrations` row. Dropping the tables again is a
-- NEW migration, never a re-run of 403. This file changes nothing and may be
-- run any number of times.
-- ===================================================================
DO $$
DECLARE
    manifest CONSTANT text[] := ARRAY[
        'praxis_conflict_scans',          '30',
        'praxis_counterfactuals',         '0',
        'praxis_corroboration_targets',   '1',
        'praxis_agent_affiliations',      '0',
        'praxis_access_log',              '0',
        'praxis_compliance_requirements', '0',
        'praxis_claims',                  '98',
        'praxis_interviews',              '28',
        'praxis_surfaced_topics',         '0',
        'praxis_departments',             '8'
    ];
    i int;
    t text;
    found bigint;
    wrong text[] := ARRAY[]::text[];
BEGIN
    FOR i IN 1 .. array_length(manifest, 1) BY 2 LOOP
        t := manifest[i];
        IF to_regclass(format('public.%I', t)) IS NULL THEN
            wrong := wrong || format('%s (absent)', t);
            CONTINUE;
        END IF;
        EXECUTE format('SELECT count(*) FROM public.%I', t) INTO found;
        IF found <> manifest[i + 1]::bigint THEN
            wrong := wrong || format('%s (found %s, expected %s)', t, found, manifest[i + 1]);
        END IF;
    END LOOP;
    IF cardinality(wrong) > 0 THEN
        RAISE EXCEPTION '403-undo: the Praxis restore is incomplete: %',
                        array_to_string(wrong, ', ')
            USING ERRCODE = '55000';
    END IF;
    RAISE NOTICE '403-undo: all ten Praxis tables are present at the archived counts';
END $$;
