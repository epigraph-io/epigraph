-- ===================================================================
-- 377-undo.sql: take migration 377 (`papers.source_digest`, its set-once
-- trigger and its column grants) back out, in ONE transaction, on the
-- migration (superuser) DSN.
--
-- READ FIRST: roll the binaries back to a build before 377 FIRST. A 377
-- binary's document ingest walk sets the column and `query_paper` reads it;
-- once it is dropped both fail (the walk rolls the whole ingest back).
--
-- WHAT IT DOES:
--   1. Drops the trigger `papers_source_digest_immutable` and its function
--      `epigraph_papers_source_digest_guard()`.
--   2. Drops `papers.source_digest` (its CHECK and its column grants go with
--      it).
--
-- WHAT IT LOSES: every recorded digest. Nothing else stores them; copy them
-- out first if they are wanted (`SELECT id, doi, source_digest FROM papers
-- WHERE source_digest IS NOT NULL`).
--
-- WHAT IT LEAVES: 377's `_sqlx_migrations` row; delete it as well if 377 is
-- to be re-applied by `epigraph-migrate`:
--   DELETE FROM _sqlx_migrations WHERE version = 377;
--
-- Idempotent: a second run changes nothing.
-- ===================================================================

BEGIN;
SET LOCAL lock_timeout = '3s';

DROP TRIGGER IF EXISTS papers_source_digest_immutable ON public.papers;
DROP FUNCTION IF EXISTS public.epigraph_papers_source_digest_guard();
ALTER TABLE public.papers DROP COLUMN IF EXISTS source_digest;

COMMIT;
