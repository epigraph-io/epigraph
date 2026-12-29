-- Migration 560: let the maintenance role DELETE a `cluster_centroids` row, so
-- `delete_empty_centroids --apply` completes on a NOSUPERUSER maintenance
-- login.
--
-- WHY. A clustering run stores one centroid per cluster. `claim_clusters` keeps
-- one row per claim, so a later run, or a split of a cluster, moves the members
-- away and leaves the centroid behind, a mean of nothing. 070 gives
-- `epigraph_maintenance` SELECT / INSERT / UPDATE here and no DELETE, and no
-- later migration grants it, so only the table owner could remove such a row.
--
-- WHY A GRANT, NOT A DEFINER. As in 247: a definer here is owned by
-- `epigraph_maintenance` and runs with that role's own privileges, so it would
-- need the same DELETE.
--
-- EFFECTIVE REACH. Any session acting as `epigraph_maintenance` can delete any
-- centroid of any run. It could already overwrite every one (070's UPDATE).
-- Nothing references the table, so no other row goes with it. A run's centroids
-- are what the next assignment places claims by: deleting those of the newest
-- run means seeding a new one. `claim_clusters` is NOT granted: a membership
-- still goes only with its claim's seal or as the table owner.
--
-- ROW SECURITY. `cluster_centroids` has none and no tenancy columns, so the
-- grant alone admits the DELETE. No application role gains anything.
--
-- DEPLOY CHECK. The grant is skipped when `epigraph_maintenance` does not exist
-- yet (as in 158 and 247). After migrating, or after creating the role later:
--   SELECT has_table_privilege('epigraph_maintenance',
--                              'public.cluster_centroids', 'DELETE');
--
-- UNDO: `docs/runbooks/560-undo.sql`.

SET LOCAL lock_timeout = '3s';

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'GRANT DELETE ON public.cluster_centroids TO epigraph_maintenance';
    END IF;
END $$;
