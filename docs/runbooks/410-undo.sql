-- ===================================================================
-- 410-undo.sql: take migration 410 (the custodial frame delete) back out, in
-- ONE transaction, on the migration (superuser) DSN.
--
-- WHAT IT DOES:
--   1. Gives DELETE on `frames` back to `epigraph_maintenance` (158's grant)
--      and takes it from `epigraph_frame_purger`.
--   2. Drops `epigraph_custodial_delete_frames`.
--
-- WHAT IT LOSES:
--   * The control: any session on the maintenance DSN can again delete any
--     frame (and cascade its BBAs, frame assignments and cached beliefs) with
--     no custodian and no audit row, as under 158.
--   * `epigraph-operator delete-frames` built with 410 calls the dropped
--     definer and fails closed (nothing written). Roll the binary back with
--     the migration.
--
-- WHAT IT LEAVES:
--   * Every `platform.frames_deleted` row (security_events is append-only).
--   * The role `epigraph_frame_purger`. Roles are cluster-wide: drop it only
--     once no database on the cluster still holds 410, after this file has
--     run in each of them (DROP ROLE fails while any database grants it
--     anything):
--       REVOKE epigraph_maintenance FROM epigraph_frame_purger;
--       DROP ROLE epigraph_frame_purger;
--   * 410's `_sqlx_migrations` row; delete it as well if 410 is to be
--     re-applied by `epigraph-migrate`:
--       DELETE FROM _sqlx_migrations WHERE version = 410;
-- ===================================================================

BEGIN;
SET LOCAL lock_timeout = '3s';

GRANT DELETE ON public.frames TO epigraph_maintenance;
REVOKE DELETE ON public.frames FROM epigraph_frame_purger;
DROP FUNCTION IF EXISTS public.epigraph_custodial_delete_frames(uuid, uuid[], text, jsonb);

COMMIT;
