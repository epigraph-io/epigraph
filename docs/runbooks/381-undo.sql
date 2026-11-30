-- ===================================================================
-- 381-undo.sql: take migration 381 (workflow endpoints in
-- `epigraph_edge_writer_scope`) back out, in ONE transaction, on the
-- migration (superuser) DSN.
--
-- READ FIRST: roll the binaries back to a build before 381 FIRST. A 381
-- binary no longer refuses a reference touching a non-public workflow; that
-- stays correct below 381 (219's meet gives such an edge the workflow's
-- group), but its tool text reports public workflow references as the
-- writer's, which below 381 they are not.
--
-- WHAT IT DOES: re-states 120's body of
-- `epigraph_edge_writer_scope(text, text)` (claim / evidence ends, a
-- synthesis source) with CREATE OR REPLACE, keeping the signature, LANGUAGE
-- sql, IMMUTABLE, 271's search path (`pg_catalog, pg_temp`), owner and ACL.
-- Never DROP: the edges trigger, the publicize definer and the legacy re-own
-- name it.
--
-- GUARD: it refuses (55000, nothing changed) unless the body is 381's or
-- already 120's (a no-op then), so it never reverts a later re-statement.
--
-- WHAT IT LEAVES:
--   * Edges written writer-owned while 381 was applied (a both-public edge
--     with a workflow end) stay their writers' and public. Nothing widens.
--     If they must go back to world, measure them first
--       SELECT relationship, count(*) FROM edges
--        WHERE visibility = 'public'
--          AND owner_group_id <> '00000000-0000-0000-0000-000000000000'::uuid
--          AND 'workflow' IN (source_type, target_type)
--        GROUP BY 1;
--     and restamp them to world as a maintenance login (that is an operator
--     decision, not part of this undo).
--   * Group-private workflow references written by a 381 binary keep their
--     meet's tenancy (correct below 381 too).
--   * 381's `_sqlx_migrations` row; delete it as well if 381 is to be
--     re-applied by `epigraph-migrate`:
--       DELETE FROM _sqlx_migrations WHERE version = 381;
-- Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE v text;
BEGIN
    SELECT md5(p.prosrc) INTO v FROM pg_catalog.pg_proc p
     WHERE p.oid = 'public.epigraph_edge_writer_scope(text, text)'::regprocedure;
    -- 381's body, or 120's (already undone).
    IF v IS DISTINCT FROM '451928649aaa9d96b18197ac7893e45e'
       AND v IS DISTINCT FROM '0b969be2cba076e02f352d0613a20260' THEN
        RAISE EXCEPTION '381-undo: epigraph_edge_writer_scope (prosrc md5 %) is neither 381''s '
                        'nor 120''s body; a later migration re-stated it, undo that first', v
            USING ERRCODE = '55000';
    END IF;
END $$;

CREATE OR REPLACE FUNCTION public.epigraph_edge_writer_scope(src_type text, tgt_type text)
RETURNS boolean
LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog, pg_temp AS $$
    SELECT COALESCE(src_type IN ('claim', 'evidence', 'synthesis')
                    AND tgt_type IN ('claim', 'evidence'), false)
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_edge_writer_scope(text, text) FROM PUBLIC;

COMMIT;
