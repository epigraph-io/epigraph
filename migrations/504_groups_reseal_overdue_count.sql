-- 504: one number for the re-key gauge: how many groups, of the whole
-- instance, have owed a re-key for more than seven days.
--
-- ===================================================================
-- 1. WHY
--
-- `epigraph_groups_reseal_required` is an instance gauge: it counts every
-- group whose `reseal_required_at` is more than seven days old. The API
-- samples it on its application login with no caller to stamp, and `groups`
-- is under FORCE ROW LEVEL SECURITY, so the count belongs in a definer that
-- answers for the instance and says nothing about any one group.
--
-- ===================================================================
-- 2. THE CHANGE
--
-- `public.epigraph_groups_reseal_overdue() RETURNS bigint`: SECURITY
-- DEFINER, owned by `epigraph_maintenance`, STABLE, path `pg_catalog,
-- pg_temp`, `TimeZone` UTC, every name schema-qualified.
--   * The number of `groups` rows whose `reseal_required_at` is set and more
--     than seven days old, every group counted. The window is 168 hours of
--     elapsed time and does not depend on session settings.
--   * NULL ("not measured") when the function's owner is not a member of
--     `epigraph_maintenance` (`epigraph_definer_bypass()`).
--
-- WHAT THE NULL DOES NOT COVER. It checks the owner's membership, not the
-- policies on `groups`. Every group is counted because `groups_tenancy` admits
-- the maintenance role; a later change to the policies of `groups` that hides
-- rows from that role would lower the count and not turn it into NULL. The
-- authority snapshot pins those policies.
--
-- WHAT IT REVEALS. One number for the instance: no id, no name, no date, no
-- per-group answer. It takes NO ARGUMENT: the seven days are part of the
-- instrument, the same for every reader.
--
-- EXECUTE: revoked from PUBLIC; granted to `epigraph_app`, the role the API's
-- sampler runs as, role-guarded like 379.
--
-- REGISTERED in `crates/epigraph-cli/src/bin/tenancy_backfill.rs`
-- `DEFERRED_DEFINER_FUNCTIONS` and `OPERATOR_FUNCTION_GRANTS` at 504.
--
-- ===================================================================
-- 3. DEPLOY ORDER AND UNDO
--
-- No order against the binaries. An API built with 504 on a database below it
-- serves and exports -1 ("not measured") with a warning on each sample; an
-- older API never calls this function.
--
-- UNDO: `docs/runbooks/504-undo.sql`. No row is read or changed by applying
-- or undoing this file.
SET LOCAL lock_timeout = '3s';

CREATE OR REPLACE FUNCTION public.epigraph_groups_reseal_overdue()
RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
SET TimeZone = 'UTC' AS $$
    SELECT CASE
        WHEN public.epigraph_definer_bypass() THEN
            (SELECT pg_catalog.count(*) FROM public.groups g
              WHERE g.reseal_required_at < pg_catalog.now() - interval '168 hours')
    END
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_groups_reseal_overdue() FROM PUBLIC;

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_groups_reseal_overdue() '
                'OWNER TO epigraph_maintenance';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_groups_reseal_overdue() '
                'TO epigraph_app';
    END IF;
END $$;
