-- Undo migration 560 (maintenance_delete_cluster_centroids): take back the
-- maintenance role's DELETE on `cluster_centroids`.
-- Run on the migration (superuser) DSN. Idempotent. Afterwards
-- `delete_empty_centroids --apply` fails on a NOSUPERUSER maintenance login
-- ("permission denied for table cluster_centroids") and changes nothing; its
-- dry run still works. Rows it has deleted do not come back.
-- 560's `_sqlx_migrations` row stays: re-granting is a NEW migration, never a
-- re-run of 560.
REVOKE DELETE ON public.cluster_centroids FROM epigraph_maintenance;
