-- ===================================================================
-- 366-undo.sql: take migration 366 (`paper_ingest_records`, the recorded
-- ingest entry of a paper, and its writer and reader definers) back out, in
-- ONE transaction, on the migration (superuser) DSN.
--
-- READ FIRST: roll the binary back FIRST, to one whose document ingest does
-- not call `epigraph_record_paper_ingest` and whose paper listing does not
-- call `epigraph_paper_ingest_records`. On a binary that calls them, every
-- document ingest and every `GET /api/v1/papers` with an ingest errors 42883
-- once this has run.
--
-- WHAT IT DOES: drops both functions (their grants go with them) and the
-- table. EVERY RECORDED INGEST ENTRY IS DISCARDED: each paper ingest is then
-- listed as derived again (agent, human and snapshot read from the binding
-- and snapshot history at its first write), and the ingest workflow ids are
-- lost, since nothing else records them. Export the table first if they are
-- wanted:
--   \copy public.paper_ingest_records TO 'paper_ingest_records.csv' CSV HEADER
--
-- WHAT IT LEAVES: 366's `_sqlx_migrations` row. Re-introducing the table is a
-- NEW migration, never a re-run of 366. Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DROP FUNCTION IF EXISTS public.epigraph_paper_ingest_records(uuid, uuid[], boolean);
DROP FUNCTION IF EXISTS public.epigraph_record_paper_ingest(uuid, uuid, uuid, text);
DROP TABLE IF EXISTS public.paper_ingest_records;

COMMIT;
