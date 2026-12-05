-- ===================================================================
-- 391-undo.sql: take migration 391 (`edges_authored_source_guard`; backlog
-- 5fb527c4) back out, in ONE transaction, on the migration (superuser) DSN.
--
-- ORDER: either order with the binary. A binary of this change refuses
-- `AUTHORED` on its generic edge writers (AUT01) whether or not the guard is
-- present, and its act paths write the edge from the principal, the claim's
-- author or the act's actor, which the guard admits; an older binary's act
-- paths write the same shapes.
--
-- WHAT GOES: the database's refusal (AUT02) of an agent-sourced `AUTHORED`
-- edge an application session inserts, or re-points onto, an agent it does
-- not write as (both triggers and their function). The application's
-- generic edge writers still refuse the relationship, but a writer that
-- skips that check (a raw INSERT or UPDATE on the application role) can
-- again credit any agent it can name.
--
-- WHAT IT LEAVES: every `edges` row (391 changed none); 391's
-- `_sqlx_migrations` row. Re-introducing the guard is a NEW migration, never a
-- re-run of 391. Idempotent.
-- ===================================================================
-- BEGIN/COMMIT: `SET LOCAL` outside a transaction block only warns, so under
-- `psql -f` in autocommit the DROP TRIGGER would wait unbounded for its
-- ACCESS EXCLUSIVE lock on `edges`, queueing every edges read and write
-- behind it.
BEGIN;
SET LOCAL lock_timeout = '3s';
DROP TRIGGER IF EXISTS edges_authored_source_guard ON public.edges;
DROP TRIGGER IF EXISTS edges_authored_source_guard_update ON public.edges;
DROP FUNCTION IF EXISTS public.epigraph_edges_authored_source_guard();
COMMIT;
