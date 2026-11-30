-- ===================================================================
-- 369-undo.sql: take migration 369 (`edges_dedup_identity_guard`;
-- backlog 69c78f9a) back out, in ONE transaction, on the migration
-- (superuser) DSN.
--
-- ORDER: run this BEFORE rolling a binary back to one older than this change.
-- A binary of this change declares `epigraph.dedup_identity_edge` around the
-- dedup act's identity-edge INSERT and the legacy backfill's; without the
-- guard the declaration is an unread transaction-local setting and both
-- still write. An older binary never declares it, so with the guard in place
-- its dedup act is refused DIE01.
--
-- WHAT GOES: the database's refusal of `properties.dedup` on an edge write
-- that is not the dedup act's. The application surfaces (HTTP and MCP edge
-- create and patch, the staged promote) still refuse a body carrying the key
-- (`epigraph_db::RESERVED_EDGE_PROPERTIES`), but a writer that skips that
-- check can again forge a dedup identity edge.
--
-- WHAT IT LEAVES: every `edges` row (369 changed none); 369's
-- `_sqlx_migrations` row. Re-introducing the guard is a NEW migration, never
-- a re-run of 369. Idempotent.
-- ===================================================================
-- BEGIN/COMMIT: `SET LOCAL` outside a transaction block only warns, so under
-- `psql -f` in autocommit the DROP TRIGGER would wait unbounded for its
-- ACCESS EXCLUSIVE lock on `edges`, queueing every edges read and write
-- behind it.
BEGIN;
SET LOCAL lock_timeout = '3s';
DROP TRIGGER IF EXISTS edges_dedup_identity_guard ON public.edges;
DROP FUNCTION IF EXISTS public.epigraph_edges_dedup_identity_guard();
COMMIT;
