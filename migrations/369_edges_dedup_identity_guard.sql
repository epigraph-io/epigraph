-- 369: the dedup identity key (`edges.properties.dedup`) is the dedup act's
-- alone, in the database (backlog 69c78f9a).
--
-- ===================================================================
-- 1. WHY
--
-- An in-force `same_as` edge `duplicate -> canonical` carrying
-- `properties.dedup` is a dedup act's record (`mark_duplicate`): the un-mark
-- retracts it, the index view lists the duplicate under its canonical by it,
-- and the revert-record lookup keys on it. A `same_as` edge WITHOUT the key is
-- somebody's assertion, and no dedup reads or retracts it.
--
-- Every application surface that writes caller edge `properties` refuses a
-- body carrying the key (`epigraph_db::RESERVED_EDGE_PROPERTIES`: HTTP and MCP
-- edge create and patch, the relate and hierarchical routes, the staged
-- promote since backlog 69c78f9a's first half). Nothing in the database did,
-- so a writer that skipped that check (a later route, a workflow step, a tool
-- on the maintenance DSN, a raw INSERT) could forge a dedup record the
-- un-mark would then act on.
--
-- ===================================================================
-- 2. THE GUARD (`edges_dedup_identity_guard`)
--
-- A SECURITY INVOKER BEFORE INSERT OR UPDATE row trigger on `edges`, on
-- 198's model (`edges_ingest_written_guard`), sharing no function with it:
--
--   * INSERT carrying the key (`properties ? 'dedup'`, any value, JSON null
--     included, on any relationship): refused, DIE01 (SQLSTATE 42501), unless
--     the transaction-local setting `epigraph.dedup_identity_edge` is 'on'.
--     Only the dedup act's identity-edge writer (`mark_duplicate_act`) and
--     the legacy-mark backfill
--     (`ClaimRepository::backfill_legacy_dedup_identity_edges_conn`) set it,
--     with set_config(..., true) inside a savepoint of their own around their
--     own INSERT, then clear it;
--   * UPDATE that ADDS the key or CHANGES its value
--     (`NEW.properties -> 'dedup' IS DISTINCT FROM OLD.properties -> 'dedup'`
--     with the key present on NEW): refused the same way;
--   * every other UPDATE passes: one that keeps the key (a tenancy re-meet,
--     which the claims propagation and the re-point triggers run on
--     existing identity edges; the un-mark's retraction, `valid_to`; a merge
--     of other properties) or drops it (the edge then no longer reads as a
--     dedup record, as 198 lets an ingest marker be dropped).
--
-- Unlike 198 it does NOT drop the key on a re-point: the dedup repair and the
-- supersede re-points exclude identity edges (`NOT (relationship = 'same_as'
-- AND properties ? 'dedup')`), and moving one is not this guard's question.
-- Nor does it judge an UPDATE that leaves the key as it is but changes the
-- rest of the row: re-pointing an existing keyed edge, or un-retracting one
-- (`valid_to` back to NULL), passes. No application path does either today
-- (the edge patch can only set `valid_to`, never clear it); a guard on those
-- is the writer-owned-edges question, not this key's.
--
-- No privileged arm: the superuser and maintenance roles are refused like the
-- application role. A database login can set the setting itself, as it can
-- write any row: the guarantee is against every writer that does not declare
-- itself the act (HTTP, MCP, the staged promote, the workflow executor, a
-- maintenance tool, any later writer), not against a deliberate forger that
-- holds a database login. The application layer still refuses the key first,
-- so an application caller reads a 400 rather than this error.
--
-- Shape: plpgsql, SECURITY INVOKER, `SET search_path = pg_catalog, pg_temp`
-- (271's rule for trigger functions), every built-in schema-qualified.
-- EXECUTE revoked from PUBLIC (a trigger function needs none to fire).
--
-- ===================================================================
-- 3. EXISTING ROWS
--
-- Untouched. Unlike 198's marker, the key is written by the act on every
-- mark, so the existing rows are mostly real records; the guard only judges
-- writes. A row a writer forged before this guard stays until an operator
-- measures and retracts it (migrations/README.md, 369, gives the query).
--
-- ===================================================================
-- UNDO: docs/runbooks/369-undo.sql
--   DROP TRIGGER IF EXISTS edges_dedup_identity_guard ON public.edges;
--   DROP FUNCTION IF EXISTS public.epigraph_edges_dedup_identity_guard();
-- No rows, tables or policies change here.
-- **Applied to throwaway databases only, NOT to any deployed database.**
SET LOCAL lock_timeout = '3s';

CREATE OR REPLACE FUNCTION public.epigraph_edges_dedup_identity_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NEW.properties ? 'dedup'
       AND (TG_OP = 'INSERT'
            OR NOT (OLD.properties ? 'dedup')
            OR (NEW.properties -> 'dedup') IS DISTINCT FROM (OLD.properties -> 'dedup'))
       -- COALESCE: an unset setting reads NULL on a session that never set
       -- it (and '' on one that did), and a NULL here would admit the write.
       AND NOT COALESCE(
               pg_catalog.current_setting('epigraph.dedup_identity_edge', true) = 'on',
               false) THEN
        RAISE EXCEPTION 'DIE01: properties.dedup is reserved for the identity edge a '
                        'dedup act writes (mark_duplicate); nothing was written'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION public.epigraph_edges_dedup_identity_guard() FROM PUBLIC;

DROP TRIGGER IF EXISTS edges_dedup_identity_guard ON public.edges;
CREATE TRIGGER edges_dedup_identity_guard
    BEFORE INSERT OR UPDATE ON public.edges
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_edges_dedup_identity_guard();
