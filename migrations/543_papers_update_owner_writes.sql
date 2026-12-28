-- 543_papers_update_owner_writes.sql
-- Only a writer of a paper's owner group changes the paper's fields.
--
-- WHY
-- A `papers` row belongs to the group of the ingest that wrote it (246), and
-- 246's INSERT and DELETE policies ask for a writer of that group. This file
-- states the same rule for UPDATE.
--
-- CHANGE (this one policy; 246's is the last definition)
--   * `WITH CHECK`: the owner group must be one the session writes. The owner
--     of a row cannot change under an UPDATE (246's `papers_owner_immutable`),
--     so checking the new row checks the old one.
--   * `USING` stays as 246 wrote it, and it decides more than UPDATE: a
--     `SELECT ... FOR UPDATE` or `FOR SHARE` returns only rows it admits. A
--     public paper is shared, so a second team's ingest of the document must
--     find its row and LOCK it, against a merge or a correction of the paper
--     and against another ingest that changes its author list. It reads the row
--     as it stands and changes nothing in it.
--
-- WHAT A SESSION SEES
--   * a writer of the owner group: as before (title, journal and a NULL source
--     digest are the application role's only UPDATE columns: 255, 377);
--   * a reader of the row who does not write its group: 42501, on a public
--     paper and on its own team's;
--   * a row it may not read: 0 rows, the answer for an id that does not exist.
--   A paper owned by the world group (every row older than 246) has no writer:
--   a maintenance session or 376's audited correction changes it.
--
-- UNCHANGED: the other policies, the grants, the triggers, every row. The
-- definers that write papers (255, 376, 406, 517) run as the maintenance role
-- and keep their arm.
--
-- DEPLOY: install the binaries of this build BEFORE this file, or with it.
-- They read which rows they may change and work on either policy. An older
-- binary's ingest or `POST /api/v1/papers` of a public document whose paper
-- belongs to another group is refused (42501, nothing written) once this is in.
--
-- UNDO: `docs/runbooks/543-undo.sql`, before `246-undo.sql`.

SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    -- `pg_get_expr` prints `public.` or not after the session's search_path.
    v_using text;
    v_check text;
    v_read  text := '(( SELECT epigraph_bypass() AS epigraph_bypass) OR ( SELECT epigraph_definer_bypass() AS epigraph_definer_bypass) OR ((visibility)::text = ''public''::text) OR (owner_group_id = ANY (( SELECT epigraph_session_groups() AS epigraph_session_groups)::uuid[])))';
BEGIN
    SELECT replace(pg_get_expr(p.polqual, p.polrelid), 'public.', ''),
           replace(pg_get_expr(p.polwithcheck, p.polrelid), 'public.', '')
      INTO v_using, v_check
      FROM pg_catalog.pg_policy p
     WHERE p.polrelid = 'public.papers'::regclass AND p.polname = 'papers_update'
       AND p.polcmd = 'w' AND p.polpermissive AND p.polroles = '{0}'::oid[];
    IF v_using IS DISTINCT FROM v_read
       OR v_check IS DISTINCT FROM v_read THEN
        RAISE EXCEPTION '543: policy papers_update is not 246''s (USING %, WITH CHECK %); '
                        'nothing was changed',
                        COALESCE(v_using, '(absent)'), COALESCE(v_check, '(absent)')
            USING ERRCODE = '55000',
                  HINT = 'Another migration re-stated it, or 246 is not applied. Apply a reconciling migration that carries both deltas instead of this one.';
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
        OR owner_group_id = ANY ((SELECT public.epigraph_writable_groups())::uuid[]));
