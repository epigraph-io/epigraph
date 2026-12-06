-- Migration 403: drop the ten parked Praxis tables (backlog 79c0fb86).
--
-- ===================================================================
-- 1. WHY
-- ===================================================================
--
-- `praxis_access_log`, `praxis_agent_affiliations`, `praxis_claims`,
-- `praxis_compliance_requirements`, `praxis_conflict_scans`,
-- `praxis_corroboration_targets`, `praxis_counterfactuals`,
-- `praxis_departments`, `praxis_interviews` and `praxis_surfaced_topics` were
-- created in this database by the separate Praxis service's own migrations,
-- never by this ledger: no file here creates them, and this repository has
-- no Praxis crate, route or test. Praxis is parked; its interviews land as
-- ordinary claims, so the Praxis-specific tables are not needed. The operator
-- decided (2026-12-04) to drop them after every row was archived offline,
-- table by table, with a row count per table:
--
--     praxis_claims 98, praxis_conflict_scans 30,
--     praxis_corroboration_targets 1, praxis_departments 8,
--     praxis_interviews 28, the other five 0.
--
-- ===================================================================
-- 2. WHAT
-- ===================================================================
--
-- One DO block; nothing changes on any refusal.
--
--   a. READ-ALL (42501). For each table that is present, the session must
--      see every row: a superuser, BYPASSRLS, a table with row security off,
--      or the table's owner on a table that does not FORCE it. Otherwise row
--      security could hide rows from the count in (c), and a table archived
--      empty would match 0 while holding rows the session cannot see.
--   b. LOCK, held to commit, first the tables OUTSIDE the ten that the
--      present ones reference by foreign key (`agents` and `claims` in the
--      known shape; read from pg_constraint, in name order), then every
--      present table, in the drop order. Dropping a table with a foreign key
--      removes the key's triggers from the referenced table, so (d) takes
--      ACCESS EXCLUSIVE on `claims` and `agents` anyway; taking it here,
--      BEFORE any Praxis table, makes 403 wait for the kernel tables while
--      holding nothing a kernel writer could need (a `DELETE FROM claims`
--      checks `praxis_claims` through its RESTRICT key: the reverse order
--      could deadlock). Locking the Praxis tables means no row can land
--      between the count and the drop. Any open transaction that has
--      touched one of these tables, even a read, makes this wait up to
--      `lock_timeout` (3s), then 55P03 with nothing changed. With none of
--      the ten present nothing is locked.
--   c. COUNT (55000). Each present table must hold exactly its archived
--      count. Every mismatch is named in one error, `<table> (found N,
--      expected M)`. A difference means rows changed after the archive:
--      re-archive and decide before 403 can run. An ABSENT table is skipped,
--      so a database built from this ledger alone (none of the ten exists)
--      applies 403 as a no-op.
--   d. DROP TABLE IF EXISTS ... RESTRICT, children before parents (the order
--      of the manifest below). That removes each table's columns,
--      constraints, indexes, triggers (their `*_updated_at` triggers and
--      166's `role_agent_write_check`), policies and grants. Their foreign
--      keys point only out (to `claims`, `agents`) or among the ten; nothing
--      else references them, so RESTRICT refuses (2BP01) anything unexpected
--      instead of removing it.
--
-- NOT CHANGED: `public.update_updated_at_column()` (001's; the Praxis
-- migrations only re-stated it) and 166's `epigraph_role_agent_write_check()`
-- serve other tables and stay. Tables the Praxis service may have created
-- under names without the `praxis_` prefix are out of scope.
--
-- ===================================================================
-- 3. DEPLOY AND UNDO
-- ===================================================================
--
-- MEASURE FIRST, right before deploying: `SELECT count(*)` of each of the
-- ten as a superuser, compared with the counts above; and
-- `SELECT relname, pg_get_userbyid(relowner) FROM pg_class
--   WHERE relname LIKE 'praxis\_%'` (DROP TABLE needs the owner: apply as a
-- superuser or that owner). A count that differs makes 403 refuse, which
-- stops the migration run and every later file. Also list the tables the
-- ten reference:
-- `SELECT DISTINCT confrelid::regclass FROM pg_constraint
--   WHERE contype = 'f' AND conrelid::regclass::text LIKE 'praxis\_%'`
-- (`claims` and `agents` in the known shape). Locking them ACCESS EXCLUSIVE
-- needs their owner, a superuser, or UPDATE, DELETE or TRUNCATE on them.
--
-- QUIET WINDOW: 403 holds ACCESS EXCLUSIVE on those kernel tables (not only
-- on the ten) until it commits. While it waits for them (at most 3s), every
-- new query on `claims` and `agents` queues behind it; any session that
-- keeps a transaction open on them past 3s (a long read, a dump, a vacuum
-- that will not yield, another service) makes 403 fail with 55P03, nothing
-- changed, and the migration run (and so the API restart) stops. Deploy
-- when no long transaction touches `claims`, `agents` or the ten, and no
-- Praxis process is connected.
--
-- BEFORE applying, keep a schema-only dump of the ten tables
-- (`pg_dump --schema-only` with one `--table=public.<name>` per table):
-- their deployed shape (columns, owners, grants, triggers) is not
-- reproducible from any file in this repository. Undo:
-- `docs/runbooks/403-undo.sql` (restore that dump, reload the archived rows,
-- then run the file to verify the ten tables and their counts).
--
-- Binary: either order (no code in this repository names the tables), but
-- the QUIET WINDOW above applies to the migration run itself.
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    -- The archived counts, children before parents (the drop order).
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
    expected bigint;
    found bigint;
    rel regclass;
    present text[] := ARRAY[]::text[];
    present_rels oid[] := ARRAY[]::oid[];
    blind text[] := ARRAY[]::text[];
    mismatched text[] := ARRAY[]::text[];
    sees_all boolean;
    parent regclass;
BEGIN
    SELECT r.rolsuper OR r.rolbypassrls INTO sees_all
      FROM pg_catalog.pg_roles r WHERE r.rolname = current_user;
    sees_all := COALESCE(sees_all, false);

    -- (a) read-all, over the tables that are present.
    FOR i IN 1 .. array_length(manifest, 1) BY 2 LOOP
        t := manifest[i];
        rel := to_regclass(format('public.%I', t));
        CONTINUE WHEN rel IS NULL;
        present := present || t;
        present_rels := present_rels || rel::oid;
        IF NOT sees_all AND EXISTS (
               SELECT 1 FROM pg_catalog.pg_class c
                WHERE c.oid = rel AND c.relrowsecurity
                  AND (c.relforcerowsecurity
                       OR NOT pg_catalog.pg_has_role(current_user, c.relowner, 'USAGE')))
        THEN
            blind := blind || t;
        END IF;
    END LOOP;
    IF cardinality(blind) > 0 THEN
        RAISE EXCEPTION '403: role % cannot read every row of %: row security is on and '
                        'the role is not a superuser, has no BYPASSRLS, and is not the '
                        'owner of a table that does not FORCE it, so the count check could '
                        'pass over rows it cannot see. Nothing was changed. Run as a superuser.',
                        current_user, array_to_string(blind, ', ')
            USING ERRCODE = '42501';
    END IF;

    -- (b) first the kernel tables the present ones reference (the drop
    -- would take them anyway, after the Praxis tables), then every present
    -- table, all held to commit before counting.
    FOR parent IN
        SELECT k.rel FROM (
            SELECT DISTINCT con.confrelid::regclass AS rel
              FROM pg_catalog.pg_constraint con
             WHERE con.contype = 'f'
               AND con.conrelid = ANY (present_rels)
               AND NOT con.confrelid = ANY (present_rels)) k
         ORDER BY k.rel::text
    LOOP
        EXECUTE format('LOCK TABLE %s IN ACCESS EXCLUSIVE MODE', parent);
    END LOOP;
    FOREACH t IN ARRAY present LOOP
        EXECUTE format('LOCK TABLE public.%I IN ACCESS EXCLUSIVE MODE', t);
    END LOOP;

    -- (c) each present table holds exactly its archived count.
    FOR i IN 1 .. array_length(manifest, 1) BY 2 LOOP
        t := manifest[i];
        CONTINUE WHEN NOT t = ANY (present);
        expected := manifest[i + 1]::bigint;
        EXECUTE format('SELECT count(*) FROM public.%I', t) INTO found;
        IF found <> expected THEN
            mismatched := mismatched
                || format('%s (found %s, expected %s)', t, found, expected);
        END IF;
    END LOOP;
    IF cardinality(mismatched) > 0 THEN
        RAISE EXCEPTION '403: Praxis table(s) do not hold the archived row counts: %. Rows '
                        'changed after the archive was taken; re-archive them and decide '
                        'before dropping. Nothing was changed.',
                        array_to_string(mismatched, ', ')
            USING ERRCODE = '55000';
    END IF;

    -- (d) drop, children before parents; RESTRICT refuses an unexpected
    -- dependant.
    FOR i IN 1 .. array_length(manifest, 1) BY 2 LOOP
        EXECUTE format('DROP TABLE IF EXISTS public.%I RESTRICT', manifest[i]);
    END LOOP;
END $$;
