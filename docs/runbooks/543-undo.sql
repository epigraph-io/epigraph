-- Undo migration 543 (papers_update_owner_writes): put 246's `papers_update`
-- policy back.
--
-- EFFECT: the policy no longer asks for a writer of the paper's owner group.
-- No row changes. The binaries built with 543 work on either policy and need
-- no rollback: they go on changing only the papers their caller writes.
--
-- ORDER: run this BEFORE `246-undo.sql`, which drops the policy.
--
-- PRECONDITION: the policy must be 543's (or already 246's), else 55000 and
-- nothing is changed: a later migration that re-stated it is undone first.
-- Run on the migration (superuser) DSN, in one transaction. Idempotent. 543's
-- `_sqlx_migrations` row stays; re-introducing the change is a NEW migration.
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    -- `pg_get_expr` prints `public.` or not after the session's search_path.
    v_using text;
    v_check text;
    v_read  text := '(( SELECT epigraph_bypass() AS epigraph_bypass) OR ( SELECT epigraph_definer_bypass() AS epigraph_definer_bypass) OR ((visibility)::text = ''public''::text) OR (owner_group_id = ANY (( SELECT epigraph_session_groups() AS epigraph_session_groups)::uuid[])))';
    v_write text := '(( SELECT epigraph_bypass() AS epigraph_bypass) OR ( SELECT epigraph_definer_bypass() AS epigraph_definer_bypass) OR (owner_group_id = ANY (( SELECT epigraph_writable_groups() AS epigraph_writable_groups)::uuid[])))';
BEGIN
    SELECT replace(pg_get_expr(p.polqual, p.polrelid), 'public.', ''),
           replace(pg_get_expr(p.polwithcheck, p.polrelid), 'public.', '')
      INTO v_using, v_check
      FROM pg_catalog.pg_policy p
     WHERE p.polrelid = 'public.papers'::regclass AND p.polname = 'papers_update'
       AND p.polcmd = 'w' AND p.polpermissive AND p.polroles = '{0}'::oid[];
    IF v_using IS DISTINCT FROM v_read
       OR (v_check IS DISTINCT FROM v_write AND v_check IS DISTINCT FROM v_read) THEN
        RAISE EXCEPTION '543-undo: policy papers_update is not 543''s or 246''s (USING %, WITH CHECK %); '
                        'nothing was changed',
                        COALESCE(v_using, '(absent)'), COALESCE(v_check, '(absent)')
            USING ERRCODE = '55000',
                  HINT = 'A later migration re-stated it. Undo that migration first.';
    END IF;
END $$;

ALTER POLICY papers_update ON public.papers
    USING (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR visibility = 'public'
        OR owner_group_id = ANY ((SELECT public.epigraph_session_groups())::uuid[]))
    WITH CHECK (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR visibility = 'public'
        OR owner_group_id = ANY ((SELECT public.epigraph_session_groups())::uuid[]));

COMMIT;
