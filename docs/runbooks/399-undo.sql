-- ===================================================================
-- 399-undo.sql: take migration 399 (`edges_reserved_act_keys_guard`;
-- backlog 9fbd69f7) back out, in ONE transaction, on the migration
-- (superuser) DSN.
--
-- ORDER: run this BEFORE rolling a binary back to one older than this change.
-- A binary of this change declares `epigraph.supersede_act_edge` around the
-- supersede act's act-edge INSERT, `epigraph.ingest_record_edge` around the
-- ingest record's INSERT and `epigraph.ingest_authorship_edge` around the
-- ingest's `agent -authored-> paper` INSERT; without the guard each
-- declaration is an unread transaction-local setting and every act still
-- writes. An older binary never declares them, so with the guard in place
-- its supersede act is refused REK01 and its document ingest REK02/REK03.
--
-- WHAT GOES: the database's refusal of `properties.supersede_act`,
-- `ingested_by`, `created_claim`, `ingest_authors` and `replaces_author` on
-- an edge write that is not the owning act's. The application surfaces
-- (HTTP and MCP edge create and patch, the relate and hierarchical routes,
-- the staged promote) still refuse a body carrying them
-- (`epigraph_db::RESERVED_EDGE_PROPERTIES`), but a writer that skips that
-- check can again forge a supersession's act edge, an ingest record or an
-- ingest authorship, or rewrite one's values.
--
-- WHAT IT LEAVES: every `edges` row (399 changed none); 399's
-- `_sqlx_migrations` row. Re-introducing the guard is a NEW migration, never
-- a re-run of 399. Idempotent.
-- ===================================================================
-- BEGIN/COMMIT: `SET LOCAL` outside a transaction block only warns, so under
-- `psql -f` in autocommit the DROP TRIGGER would wait unbounded for its
-- ACCESS EXCLUSIVE lock on `edges`, queueing every edges read and write
-- behind it.
BEGIN;
SET LOCAL lock_timeout = '3s';
DROP TRIGGER IF EXISTS edges_reserved_act_keys_guard ON public.edges;
DROP FUNCTION IF EXISTS public.epigraph_edges_reserved_act_keys_guard();
COMMIT;
