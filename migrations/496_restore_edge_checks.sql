-- 496_restore_edge_checks.sql
-- Put back the two CHECK constraints of migration 001 that `edges` can lack.
--
-- WHY
-- A database whose `edges` was created before migration 001 was written can
-- record 001 as applied and still lack constraints that 001 defines: the
-- ledger says a version was recorded, not that every object of it exists. No
-- later migration states these two again, so nothing would ever add them:
--   * `edges_no_self_loop`: an edge from a row to itself (same id, same type);
--   * `edges_relationship_not_empty`: a relationship of blanks only.
-- Code, comments and tests count on both, and every database built from 001
-- enforces both.
--
-- CHANGE
-- Each constraint that is missing is added with 001's definition and name.
-- Where both stand, this file does nothing and takes no lock on `edges`.
--
-- WHY `NOT VALID`
-- Such a database can hold rows that break a rule it never had. `NOT VALID`
-- checks every INSERT and UPDATE from now on and does not read the old rows,
-- so they neither stop this file nor change. Two consequences:
--   * an old row that breaks the rule can be deleted, but ANY update of it is
--     refused (23514), also one that only sets `valid_to`. Retire such a row
--     before this file runs, if it is to be retired;
--   * the constraint stays unvalidated here. When no row breaks it, run
--       ALTER TABLE public.edges VALIDATE CONSTRAINT <name>;
--     by hand. It reads the whole table under SHARE UPDATE EXCLUSIVE, which
--     blocks no read or write. It is not done here because this transaction
--     holds the stronger lock below until it commits.
-- A database built from 001 has both validated and is not changed.
--
-- LOCKS
-- One ALTER TABLE takes ACCESS EXCLUSIVE on `edges` until this file commits.
-- It changes the catalog only (no scan, no rewrite), so the time does not
-- grow with the table. The wait for the lock is the risk: reads and writes of
-- `edges` queue behind it, for at most the 3 s `lock_timeout`; then the file
-- fails, changes nothing and can be run again at a quiet moment.
--
-- The comment put on each constraint added here is how the undo tells it from
-- one that 001 created.
--
-- UNDO: `docs/runbooks/496-undo.sql`. DEPLOY: no order against the binaries.

SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_missing text[];
    v_add     text;
    v_name    text;
BEGIN
    SELECT array_agg(w.name ORDER BY w.name),
           string_agg(format('ADD CONSTRAINT %I CHECK (%s) NOT VALID', w.name, w.rule), ', '
                      ORDER BY w.name)
      INTO v_missing, v_add
      FROM (VALUES
              ('edges_no_self_loop',
               'source_id <> target_id OR source_type::text <> target_type::text'),
              ('edges_relationship_not_empty',
               'length(TRIM(BOTH FROM relationship)) > 0')
           ) AS w(name, rule)
     WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c
                        WHERE c.conrelid = 'public.edges'::regclass
                          AND c.contype = 'c'
                          AND c.conname = w.name);

    IF v_missing IS NULL THEN
        RETURN;
    END IF;

    EXECUTE 'ALTER TABLE public.edges ' || v_add;
    FOREACH v_name IN ARRAY v_missing LOOP
        EXECUTE format('COMMENT ON CONSTRAINT %I ON public.edges IS %L',
                       v_name, 'Restored by migration 496');
    END LOOP;
    RAISE NOTICE '496: added to public.edges, NOT VALID: %', array_to_string(v_missing, ', ');
END $$;
