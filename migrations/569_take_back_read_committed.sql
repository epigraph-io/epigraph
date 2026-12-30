-- 569_take_back_read_committed.sql: a take-back runs only under READ COMMITTED.
--
-- WHY. Since 545 a take-back waits for the writers that have open work on what it takes
-- back, and then asks what they wrote: evidence, a challenge or a belief entry of
-- somebody who would lose the claim refuses it (396, 524). The question is asked by a
-- later statement, and under READ COMMITTED a later statement has a newer snapshot. Under
-- REPEATABLE READ or SERIALIZABLE it has the snapshot the transaction began with. 370 and
-- 479 refuse those levels for the same reason. The services run every act under READ
-- COMMITTED, so none of their calls is refused.
--
-- WHAT CHANGES. The first statement of `epigraph_narrow_claims(uuid[], text, text)` (516,
-- edited by 545) and of `epigraph_return_workflow_rows(uuid[], text)` (524, edited by
-- 545): under any other level `VIS03` (22023), nothing changed. Each definition is read,
-- the statement put in and the result compared with the expected one, as 545 does; owner,
-- ACL and comment stay.
--
-- GUARD: refuses (55000) over any other body of the two. A later migration that re-states
-- one of them starts from the body this file leaves.
--
-- DEPLOY: after 545. No order against the binaries. No row changes.
--
-- UNDO: docs/runbooks/569-undo.sql, BEFORE 545-undo.sql.
SET LOCAL lock_timeout = '3s';

DO $do$
DECLARE
    r record;
    v_md5 text;
    v_def text;
BEGIN
    FOR r IN SELECT * FROM (VALUES
        ('public.epigraph_narrow_claims(uuid[], text, text)',
         '5c8ec34a6e20d37ecfb64b4581a3abf4', '8c79e3e18fce4690e45f3ea17a54c739'),
        ('public.epigraph_return_workflow_rows(uuid[], text)',
         'e229d98208e46002e7c311d1cb211645', 'be366550fe784be5fac55c4f00cbf942')) x(fn, was, becomes)
    LOOP
        SELECT md5(p.prosrc) INTO v_md5 FROM pg_catalog.pg_proc p
         WHERE p.oid = to_regprocedure(r.fn);
        IF v_md5 IS DISTINCT FROM r.was THEN
            RAISE EXCEPTION '569: % (prosrc md5 %) is not the body this file edits; edit the present body in a later '
                            'migration instead. Nothing was changed', r.fn, COALESCE(v_md5, '(absent)')
                USING ERRCODE = '55000';
        END IF;
    END LOOP;

    v_def := pg_catalog.pg_get_functiondef(to_regprocedure('public.epigraph_narrow_claims(uuid[], text, text)'));
    v_def := replace(v_def, $old$    v_links uuid[];  -- 545
BEGIN
    PERFORM pg_catalog.set_config('epigraph.author_narrowing_report', '', true);  -- 516
$old$, $new$    v_links uuid[];  -- 545
BEGIN
    -- 569: a statement that waited here must see what the writer it waited for wrote.
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'VIS03: a take-back runs only under READ COMMITTED (this transaction is %): '
                        'under an older snapshot it would not see the evidence, challenges and '
                        'belief entries it waited for; nothing was changed',
                        current_setting('transaction_isolation')
            USING ERRCODE = '22023', HINT = 'Call it under READ COMMITTED (the default).';
    END IF;
    PERFORM pg_catalog.set_config('epigraph.author_narrowing_report', '', true);  -- 516
$new$);
    EXECUTE v_def;

    v_def := pg_catalog.pg_get_functiondef(to_regprocedure('public.epigraph_return_workflow_rows(uuid[], text)'));
    v_def := replace(v_def, $old$    v_links uuid[];  -- 545
BEGIN
    IF v_principal IS NULL THEN
$old$, $new$    v_links uuid[];  -- 545
BEGIN
    -- 569: a statement that waited here must see what the writer it waited for wrote.
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'VIS03: a take-back runs only under READ COMMITTED (this transaction is %): '
                        'under an older snapshot it would not see the evidence, challenges and '
                        'belief entries it waited for; nothing was changed',
                        current_setting('transaction_isolation')
            USING ERRCODE = '22023', HINT = 'Call it under READ COMMITTED (the default).';
    END IF;
    IF v_principal IS NULL THEN
$new$);
    EXECUTE v_def;

    IF (SELECT md5(p.prosrc) FROM pg_catalog.pg_proc p WHERE p.oid = to_regprocedure('public.epigraph_narrow_claims(uuid[], text, text)')) IS DISTINCT FROM '8c79e3e18fce4690e45f3ea17a54c739'
       OR (SELECT md5(p.prosrc) FROM pg_catalog.pg_proc p WHERE p.oid = to_regprocedure('public.epigraph_return_workflow_rows(uuid[], text)')) IS DISTINCT FROM 'be366550fe784be5fac55c4f00cbf942' THEN
        RAISE EXCEPTION '569: an edited body is not the expected one; nothing was changed'
            USING ERRCODE = '55000';
    END IF;
END $do$;
