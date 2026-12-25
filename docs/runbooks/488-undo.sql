-- ===================================================================
-- 488-undo.sql: take migration 488 (ending a community membership clears the
-- stored community beliefs that counted it) back out, in ONE transaction, on
-- the migration (superuser) DSN.
--
-- EFFECT: the trigger on `community_members` and its function go. A binary
-- from before 488 clears the rows its caller may write, as it did; the binary
-- of 488 has no cleanup of its own, so roll it back FIRST.
--
-- WHAT IT LEAVES: every row. A community belief cleared meanwhile is written
-- again by the next submission of a member. 488's `_sqlx_migrations` row stays;
-- re-introducing the change is a NEW migration, never a re-run of 488.
--
-- ORDER: none against the other undo files. Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DROP TRIGGER IF EXISTS community_members_clear_folds ON public.community_members;
DROP FUNCTION IF EXISTS public.epigraph_community_member_clear_folds();

COMMIT;
