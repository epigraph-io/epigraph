-- ===================================================================
-- 393-undo.sql: take migration 393 (`epigraph_theme_centroid_servable`, the
-- per-viewer theme-centroid test, and the `claim_themes` tenancy_exempt
-- review; backlog 408e1f7a) back out, in ONE transaction, on the migration
-- (superuser or maintenance) DSN.
--
-- READ FIRST: roll the API and MCP servers back to a build that does not
-- call the definer FIRST. A 393 build calls it on every recall theme leg
-- (route auto / hierarchical) and every diverse shortlist (MCP
-- `recall_with_context diverse=true`, REST `/api/v1/search/semantic
-- ?diverse=true`), which error (42883) once it is gone.
--
-- WHAT IT DOES:
--   * drops `public.epigraph_theme_centroid_servable(uuid, boolean, uuid[])`;
--   * restores 069's `claim_themes` tenancy_exempt residual and its
--     `reviewed_by = 'PENDING'`.
-- Nothing else: 393 created no table, column, policy or grant on anything
-- but its own function.
--
-- WHAT IT LEAVES: 393's `_sqlx_migrations` row; delete it as well if 393 is
-- to be re-applied by `epigraph-migrate`:
--       DELETE FROM _sqlx_migrations WHERE version = 393;
--
-- WHAT UNDOING RE-OPENS: a caller who reads one member of a theme made
-- mostly of claims it cannot read is routed by that theme's centroid again,
-- and (on an older build) a diverse shortlist ranks themes made only of such
-- claims.
--
-- Idempotent: a second run changes nothing.
-- ===================================================================

BEGIN;
SET LOCAL lock_timeout = '3s';

DROP FUNCTION IF EXISTS public.epigraph_theme_centroid_servable(uuid, boolean, uuid[]);

UPDATE public.tenancy_exempt SET
    residual = 'A centroid computed over a mixed public/private set reveals topical '
               'adjacency. Control is PR-09 viewer-scoped clustering, not a column.',
    reviewed_by = 'PENDING',
    reviewed_at = now()
 WHERE table_name = 'claim_themes';

COMMIT;
