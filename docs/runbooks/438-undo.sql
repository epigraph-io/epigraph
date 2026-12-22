-- ===================================================================
-- 438-undo.sql: take migration 438 (`edges_corroborated_source_guard` and the
-- `CORROBORATED` row of `relation_registry`; backlog 99569e93) back out, in
-- ONE transaction, on the migration (superuser) DSN.
--
-- ORDER: either order with the binary, which neither reads the registry
-- table nor needs the guard. Independent of 391's undo (another function on
-- other triggers). Run it before or after `416-undo.sql`, which drops the
-- whole registry table.
--
-- WHAT GOES: the database's refusal (COR02) of a `CORROBORATED` edge that a
-- stamped session writes from anyone but its principal, or an unstamped
-- application session writes at all. The application's generic edge writers
-- and ingests still refuse the name (COR01); a raw INSERT or UPDATE on the
-- application role can again record a re-assertion by any agent.
--
-- WHAT IT LEAVES: every `edges` row (438 changed none); 438's
-- `_sqlx_migrations` row. Re-introducing the guard is a NEW migration.
-- Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';
DROP TRIGGER IF EXISTS edges_corroborated_source_guard ON public.edges;
DROP TRIGGER IF EXISTS edges_corroborated_source_guard_update ON public.edges;
DROP FUNCTION IF EXISTS public.epigraph_edges_corroborated_source_guard();
DO $$ BEGIN
    IF to_regclass('public.relation_registry') IS NOT NULL THEN
        DELETE FROM public.relation_registry WHERE relationship = 'CORROBORATED';
    END IF;
END $$;
COMMIT;
