-- 433: `claim_versions` is frozen history. No application session adds a row;
-- the rows it already has stay, readable as before.
--
-- ===================================================================
-- 0. WHY THIS FILE EXISTS
-- ===================================================================
--
-- `claim_versions` (001) was meant to hold one snapshot per edit of a claim.
-- Its only writer was the HTTP supersede route, which added a row for the
-- successor under a SAVEPOINT with `created_by` = the acting agent. The MCP
-- supersede, every other act and every SQL function in this tree write none,
-- so the table was never the edit history it was named for: it held a
-- partial, transport-dependent record of supersessions.
--
-- The actor of a supersession is recorded, on every transport, by the act's
-- `AUTHORED` edge onto the successor (`supersede_act_conn`, from its
-- `SupersedeActor`), and by the predecessor's `retired_by`, which 398's guard
-- stamps with the session principal. 391's guard admits the act edge under its
-- arm (e) on the application's reservation of the `supersede_act` key, not on
-- a check of the edge's source (the known gap 391 records; backlog 5fb527c4
-- stays open for it). The version row's `created_by` was likewise an
-- application-supplied value the database never checked, so freezing the table
-- loses no record the database vouched for: the version row added nothing the
-- act edge and `retired_by` do not hold.
-- The operator ruled to freeze the table and keep its existing rows as
-- history; the route stops writing it in the same change.
--
-- ===================================================================
-- 1. WHAT THIS FILE DOES
-- ===================================================================
--
--   1. `epigraph_claim_versions_frozen()`, SECURITY INVOKER, search_path
--      pinned, EXECUTE revoked from PUBLIC: returns NEW for a privileged
--      session (`epigraph_bypass()`: the maintenance role or a superuser) or
--      inside a maintenance-owned definer frame (`epigraph_definer_bypass()`,
--      391's precedent), and otherwise raises
--      `CVF01: ` as 42501.
--   2. `claim_versions_frozen`, BEFORE INSERT FOR EACH ROW on the table.
--   3. REVOKE INSERT ON claim_versions FROM epigraph_app (077's blanket grant
--      held it), guarded on the role's existence (083 and 118's shape).
--
-- Two layers on purpose. The privilege is checked before any trigger fires,
-- so while the REVOKE holds an application INSERT is refused `permission
-- denied`. A later migration that re-issues `GRANT ... ON ALL TABLES TO
-- epigraph_app` would silently restore it (078 and 106 both warn about that
-- pattern); the trigger is the durable guard, and it refuses CVF01 then.
-- `epigraph-db/tests/claim_versions_frozen.rs` pins both.
--
-- ===================================================================
-- 2. WHAT IT DOES NOT CHANGE
-- ===================================================================
--
-- * UPDATE and DELETE. The privatization seal and unseal (`UPDATE
--   claim_versions SET content` on the maintenance connection), tenancy
--   propagation (070's definer trigger), the owner-immutable guard (115) and
--   the operator CLI's re-own, regroup and restrict all UPDATE existing rows,
--   and keep working. Refusing an application session's UPDATE of the
--   non-tenancy columns, or its DELETE, is a possible later hardening; no
--   route issues either today.
-- * Reads. The row-security policies (077), FORCE (079) and 126's elevated
--   arms are untouched, and the application role keeps SELECT and UPDATE.
-- * The maintenance role's INSERT grant (070), so seeding fixtures and a
--   maintenance repair can still add a row.
-- * 123's `epigraph_link_legacy_authors`, which still reads the existing rows'
--   `created_by` in its census.
--
-- ===================================================================
-- 3. DEPLOY
-- ===================================================================
--
-- Either order. A binary from before this change still runs its version
-- INSERT inside a SAVEPOINT after the act: on a migrated database that INSERT
-- is refused (the privilege check), the savepoint is rolled back, a warning
-- "Failed to record claim version" is logged, and the supersession commits.
-- The new binary issues no INSERT. Undo: `docs/runbooks/433-undo.sql`.

SET LOCAL lock_timeout = '3s';

-- A new function and trigger, with no predecessor: plain CREATE, so a name
-- already taken fails the migration instead of being replaced.
CREATE FUNCTION public.epigraph_claim_versions_frozen()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    -- A privileged session, or a maintenance-owned definer frame.
    IF public.epigraph_bypass() OR public.epigraph_definer_bypass() THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'CVF01: claim_versions is frozen history; a supersession is recorded by its '
                    'AUTHORED act edge'
          USING ERRCODE = '42501';
END $$;
REVOKE ALL ON FUNCTION public.epigraph_claim_versions_frozen() FROM PUBLIC;
COMMENT ON FUNCTION public.epigraph_claim_versions_frozen() IS
    'Migration 433: claim_versions is frozen history. Admits an INSERT only for a privileged '
    'session or a maintenance-owned definer frame; CVF01 (42501) otherwise.';

CREATE TRIGGER claim_versions_frozen
    BEFORE INSERT ON public.claim_versions
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_claim_versions_frozen();

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'REVOKE INSERT ON public.claim_versions FROM epigraph_app';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_app absent; 433 revokes nothing '
                     '(the CVF01 trigger still refuses its INSERTs).';
    END IF;
END $$;

COMMENT ON TABLE public.claim_versions IS
    'Frozen history (migration 433): no application session adds a row; existing rows stay '
    'readable under row security. A supersession''s actor is recorded by its AUTHORED act edge.';
