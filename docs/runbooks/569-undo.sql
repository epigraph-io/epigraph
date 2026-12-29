-- Undo migration 569 (take_back_read_committed): take the isolation check out of
-- `epigraph_narrow_claims` and `epigraph_return_workflow_rows` again.
--
-- ORDER: BEFORE 545-undo.sql, which refuses over 569's bodies. No binary needs rolling
-- back for it.
--
-- WHAT IT LEAVES: every row, and 569's `_sqlx_migrations` row (re-introducing the rule is
-- a NEW migration).
--
-- Run on the migration (superuser) DSN. One transaction, idempotent; owners and ACLs
-- stay. PRECONDITION: each live body is 569's or already the restored one, else it
-- refuses (55000) and changes nothing.
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $do$
DECLARE
    r record;
    v_md5 text;
    v_def text;
BEGIN
    FOR r IN SELECT * FROM (VALUES
        ('public.epigraph_narrow_claims(uuid[], text, text)',
         '8c79e3e18fce4690e45f3ea17a54c739', '5c8ec34a6e20d37ecfb64b4581a3abf4'),
        ('public.epigraph_return_workflow_rows(uuid[], text)',
         'be366550fe784be5fac55c4f00cbf942', 'e229d98208e46002e7c311d1cb211645')) x(fn, was, becomes)
    LOOP
        SELECT md5(p.prosrc) INTO v_md5 FROM pg_catalog.pg_proc p
         WHERE p.oid = to_regprocedure(r.fn);
        IF v_md5 IS DISTINCT FROM r.was AND v_md5 IS DISTINCT FROM r.becomes THEN
            RAISE EXCEPTION '569-undo: % (prosrc md5 %) is neither 569''s body nor the one 569 edited: a later '
                            'migration re-stated it. Undo that one first; nothing was changed', r.fn, COALESCE(v_md5, '(absent)')
                USING ERRCODE = '55000';
        END IF;
    END LOOP;

    v_def := pg_catalog.pg_get_functiondef(to_regprocedure('public.epigraph_narrow_claims(uuid[], text, text)'));
    v_def := replace(v_def, $old$    v_links uuid[];  -- 545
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
$old$, $new$    v_links uuid[];  -- 545
BEGIN
    PERFORM pg_catalog.set_config('epigraph.author_narrowing_report', '', true);  -- 516
$new$);
    EXECUTE v_def;

    v_def := pg_catalog.pg_get_functiondef(to_regprocedure('public.epigraph_return_workflow_rows(uuid[], text)'));
    v_def := replace(v_def, $old$    v_links uuid[];  -- 545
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
$old$, $new$    v_links uuid[];  -- 545
BEGIN
    IF v_principal IS NULL THEN
$new$);
    EXECUTE v_def;

    IF (SELECT md5(p.prosrc) FROM pg_catalog.pg_proc p WHERE p.oid = to_regprocedure('public.epigraph_narrow_claims(uuid[], text, text)')) IS DISTINCT FROM '5c8ec34a6e20d37ecfb64b4581a3abf4'
       OR (SELECT md5(p.prosrc) FROM pg_catalog.pg_proc p WHERE p.oid = to_regprocedure('public.epigraph_return_workflow_rows(uuid[], text)')) IS DISTINCT FROM 'e229d98208e46002e7c311d1cb211645' THEN
        RAISE EXCEPTION '569-undo: an edited body is not the expected one; nothing was changed'
            USING ERRCODE = '55000';
    END IF;
END $do$;

COMMIT;
