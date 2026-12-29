-- Undo migration 570 (documents_go_back_with_claims): put back the statements it replaced
-- in `epigraph_narrow_claims`, `epigraph_lock_claims_for_narrowing` (545),
-- `epigraph_author_take_back_candidates` and `epigraph_narrow_act_authors` (516), and drop
-- its three functions, its policy and trigger on `security_events` and its two columns of
-- `share_settings`.
--
-- ORDER: BEFORE 569-undo.sql, 545-undo.sql, 516-undo.sql and 406-undo.sql. The binaries can stay: their
-- answer then lists no document.
--
-- WHAT IT LEAVES: every document that went back, in its group; the `paper.narrowed` audit
-- rows; 570's `_sqlx_migrations` row. A document opened before the change is introduced
-- again (in a NEW migration) is not taken back.
--
-- Run on the migration (superuser) DSN. One transaction, idempotent. PRECONDITION: each
-- live body is 570's or already the restored one, else it refuses (55000) and changes
-- nothing.
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $do$
DECLARE
    r record;
    v_md5 text;
    v_def text;
BEGIN
    FOR r IN SELECT * FROM (VALUES
        ('public.epigraph_author_take_back_candidates(uuid[], uuid[], uuid[], text, uuid[])',
         'public.epigraph_author_take_back_candidates(uuid[], uuid[], uuid[], text)',
         '4656ff8d45e9c7a0b9c50a21a6c85a54', '37ecd48c9baba0ecdf00166892fd9dc7'),
        ('public.epigraph_narrow_act_authors(uuid[], uuid[], uuid[], text, text, uuid[], uuid[])',
         'public.epigraph_narrow_act_authors(uuid[], uuid[], uuid[], text, text, uuid[])',
         'e771f5b3d1c2f80d6d46a8bf1c2ef76e', '855349984f39924856457501cd52c1fa'),
        ('public.epigraph_lock_claims_for_narrowing(uuid[], text, uuid[], uuid, boolean)',
         'public.epigraph_lock_claims_for_narrowing(uuid[], text, uuid[], uuid, boolean)',
         '5ca381b4000dacf41e1d59e8c8ed0be6', 'd95fabaf21f90800c3a76d26bf19d17b'),
        ('public.epigraph_narrow_claims(uuid[], text, text)',
         'public.epigraph_narrow_claims(uuid[], text, text)',
         '56ec5735b2269d8e6cf64de81f3bcec3', '8c79e3e18fce4690e45f3ea17a54c739')) x(fn, before, was, becomes)
    LOOP
        SELECT md5(p.prosrc) INTO v_md5 FROM pg_catalog.pg_proc p
         WHERE p.oid = COALESCE(to_regprocedure(r.fn), to_regprocedure(r.before));
        IF v_md5 IS DISTINCT FROM r.was AND v_md5 IS DISTINCT FROM r.becomes THEN
            RAISE EXCEPTION '570-undo: % (prosrc md5 %) is neither 570''s body nor the one 570 edited: a later '
                            'migration re-stated it. Undo that one first; nothing was changed', r.fn, COALESCE(v_md5, '(absent)')
                USING ERRCODE = '55000';
        END IF;
    END LOOP;

    -- epigraph_author_take_back_candidates
    IF to_regprocedure('public.epigraph_author_take_back_candidates(uuid[], uuid[], uuid[], text, uuid[])') IS NOT NULL THEN
    v_def := pg_catalog.pg_get_functiondef(to_regprocedure('public.epigraph_author_take_back_candidates(uuid[], uuid[], uuid[], text, uuid[])'));
    v_def := replace(v_def, 'epigraph_author_take_back_candidates(p_claims uuid[], p_from uuid[], p_to_groups uuid[], p_to text, p_documents uuid[] DEFAULT NULL::uuid[])',
                     'epigraph_author_take_back_candidates(p_claims uuid[], p_from uuid[], p_to_groups uuid[], p_to text)');
    v_def := replace(v_def, $old$          JOIN public.papers p ON p.id = l.source_id
                              AND (p.id = ANY (going.ids)
                                   OR CASE WHEN c.wide IS NULL THEN p.visibility::text = 'public'
                                           ELSE p.visibility::text = 'group'
                                                AND p.owner_group_id = c.wide END)
$old$, $new$          JOIN public.papers p ON p.id = l.source_id
                              AND CASE WHEN c.wide IS NULL THEN p.visibility::text = 'public'
                                       ELSE p.visibility::text = 'group'
                                            AND p.owner_group_id = c.wide END
$new$);
    v_def := replace(v_def, $old$        SELECT e.source_id, c.wide, c.home, p.id <> ALL (going.ids)
          FROM c
          CROSS JOIN going
$old$, $new$        SELECT e.source_id, c.wide, c.home, true
          FROM c
$new$);
    v_def := replace(v_def, $old$    ), going AS (
        -- 570: the documents that went back, or before that is known, all that may.
        SELECT COALESCE(p_documents, ARRAY(
                   SELECT d.paper_id FROM public.epigraph_paper_take_back_candidates(
                       p_claims, p_from, p_to_groups, p_to) d WHERE p_documents IS NULL)) AS ids
    ), credited AS (
$old$, $new$    ), credited AS (
$new$);
    DROP FUNCTION public.epigraph_author_take_back_candidates(uuid[], uuid[], uuid[], text, uuid[]);
    EXECUTE v_def;
    END IF;

    -- epigraph_narrow_act_authors
    IF to_regprocedure('public.epigraph_narrow_act_authors(uuid[], uuid[], uuid[], text, text, uuid[], uuid[])') IS NOT NULL THEN
    v_def := pg_catalog.pg_get_functiondef(to_regprocedure('public.epigraph_narrow_act_authors(uuid[], uuid[], uuid[], text, text, uuid[], uuid[])'));
    v_def := replace(v_def, 'epigraph_narrow_act_authors(p_claims uuid[], p_from uuid[], p_to_groups uuid[], p_to text, p_reason text, p_locked uuid[], p_documents uuid[])',
                     'epigraph_narrow_act_authors(p_claims uuid[], p_from uuid[], p_to_groups uuid[], p_to text, p_reason text, p_locked uuid[])');
    v_def := replace(v_def, $old$                p_claims, p_from, p_to_groups, p_to, p_documents)
        ), opened AS ($old$, $new$                p_claims, p_from, p_to_groups, p_to)
        ), opened AS ($new$);
    DROP FUNCTION public.epigraph_narrow_act_authors(uuid[], uuid[], uuid[], text, text, uuid[], uuid[]);
    EXECUTE v_def;
    END IF;

    -- epigraph_lock_claims_for_narrowing
    v_def := pg_catalog.pg_get_functiondef(to_regprocedure('public.epigraph_lock_claims_for_narrowing(uuid[], text, uuid[], uuid, boolean)'));
    v_def := replace(v_def, $old$    -- 570: and the documents that may go back with them.
    PERFORM public.epigraph_lock_documents_for_narrowing(v_claims, v_groups,
        CASE WHEN p_person THEN ARRAY(
            SELECT d.paper_id FROM public.epigraph_paper_take_back_candidates(
                v_claims, v_from, v_to, p_to) d ORDER BY d.paper_id) END);
$old$, $new$    PERFORM public.epigraph_lock_claims_for_audience_change(
        v_claims, v_claims, p_author_groups => v_groups);
$new$);
    EXECUTE v_def;

    -- epigraph_narrow_claims
    v_def := pg_catalog.pg_get_functiondef(to_regprocedure('public.epigraph_narrow_claims(uuid[], text, text)'));
    v_def := replace(v_def, $old$    -- 570: the documents an act had opened with the claims go back first.
    v_documents := public.epigraph_narrow_act_papers(
        v_cls_ids, v_cls_own, v_cls_tgt, p_to, p_reason);
    -- 516: the author records the caller's group had opened follow the claims back.
    PERFORM public.epigraph_narrow_act_authors(
        v_cls_ids, v_cls_own, v_cls_tgt, p_to, p_reason, v_authors, v_documents);
$old$, $new$    -- 516: the author records the caller's group had opened follow the claims back.
    PERFORM public.epigraph_narrow_act_authors(
        v_cls_ids, v_cls_own, v_cls_tgt, p_to, p_reason, v_authors);
$new$);
    v_def := replace(v_def, $old$    PERFORM pg_catalog.set_config('epigraph.author_narrowing_report', '', true);  -- 516
    PERFORM pg_catalog.set_config('epigraph.document_narrowing_report', '', true);  -- 570
$old$, $new$    PERFORM pg_catalog.set_config('epigraph.author_narrowing_report', '', true);  -- 516
$new$);
    v_def := replace(v_def, $old$    v_links uuid[];  -- 545
    v_documents uuid[];  -- 570
BEGIN
$old$, $new$    v_links uuid[];  -- 545
BEGIN
$new$);
    EXECUTE v_def;

    IF (SELECT md5(p.prosrc) FROM pg_catalog.pg_proc p WHERE p.oid = to_regprocedure('public.epigraph_author_take_back_candidates(uuid[], uuid[], uuid[], text)')) IS DISTINCT FROM '37ecd48c9baba0ecdf00166892fd9dc7'
       OR (SELECT md5(p.prosrc) FROM pg_catalog.pg_proc p WHERE p.oid = to_regprocedure('public.epigraph_narrow_act_authors(uuid[], uuid[], uuid[], text, text, uuid[])')) IS DISTINCT FROM '855349984f39924856457501cd52c1fa'
       OR (SELECT md5(p.prosrc) FROM pg_catalog.pg_proc p WHERE p.oid = to_regprocedure('public.epigraph_lock_claims_for_narrowing(uuid[], text, uuid[], uuid, boolean)')) IS DISTINCT FROM 'd95fabaf21f90800c3a76d26bf19d17b'
       OR (SELECT md5(p.prosrc) FROM pg_catalog.pg_proc p WHERE p.oid = to_regprocedure('public.epigraph_narrow_claims(uuid[], text, text)')) IS DISTINCT FROM '8c79e3e18fce4690e45f3ea17a54c739' THEN
        RAISE EXCEPTION '570-undo: an edited body is not the expected one; nothing was changed'
            USING ERRCODE = '55000';
    END IF;
END $do$;

DO $$
DECLARE f text;
BEGIN
    FOREACH f IN ARRAY ARRAY[
        'epigraph_author_take_back_candidates(uuid[], uuid[], uuid[], text)',
        'epigraph_narrow_act_authors(uuid[], uuid[], uuid[], text, text, uuid[])'] LOOP
        IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_maintenance') THEN
            EXECUTE 'ALTER FUNCTION public.' || f || ' OWNER TO epigraph_maintenance';
        END IF;
        EXECUTE 'REVOKE EXECUTE ON FUNCTION public.' || f || ' FROM PUBLIC';
        IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app') THEN
            EXECUTE 'REVOKE EXECUTE ON FUNCTION public.' || f || ' FROM epigraph_app';
        END IF;
    END LOOP;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; these functions stay '
                     'owned by the migration runner.';
    END IF;
END $$;

DROP FUNCTION IF EXISTS public.epigraph_narrow_act_papers(uuid[], uuid[], uuid[], text, text);
DROP FUNCTION IF EXISTS public.epigraph_lock_documents_for_narrowing(uuid[], uuid[], uuid[]);
DROP FUNCTION IF EXISTS public.epigraph_paper_take_back_candidates(uuid[], uuid[], uuid[], text);
DROP TRIGGER IF EXISTS security_events_document_narrowing_rehearsal ON public.security_events;
DROP POLICY IF EXISTS security_events_paper_act_privileged ON public.security_events;
ALTER TABLE public.share_settings
    DROP COLUMN IF EXISTS paper_events_trusted_from,
    DROP COLUMN IF EXISTS paper_events_untrusted;

COMMIT;
