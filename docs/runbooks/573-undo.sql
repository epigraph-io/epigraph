-- ===================================================================
-- 573-undo.sql: take migration 573 back out, in ONE transaction, on the
-- migration (superuser) DSN.
--
-- WHAT IT DOES: re-states 042's view `alternative_set`, with 077's
-- `security_invoker`, so a retired `alternative_of` link groups its two claims
-- again in that view and in `alt_set_decisions`.
--
-- WHAT IT LEAVES: 573's `_sqlx_migrations` row; delete it as well if 573 is to
-- be re-applied by `epigraph-migrate`:
--     DELETE FROM _sqlx_migrations WHERE version = 573;
--
-- ORDER: none. No other migration or undo re-states this view, and no belief
-- or served answer reads it, so the binary needs no roll back either.
-- ===================================================================

BEGIN;
SET LOCAL lock_timeout = '3s';

CREATE OR REPLACE VIEW public.alternative_set WITH (security_invoker = true) AS
WITH RECURSIVE pairs AS (
  SELECT source_id AS a, target_id AS b
    FROM public.edges WHERE relationship = 'alternative_of'
  UNION
  SELECT target_id, source_id
    FROM public.edges WHERE relationship = 'alternative_of'
), closure AS (
  SELECT a, b FROM pairs
  UNION
  SELECT c.a, p.b FROM closure c JOIN pairs p ON c.b = p.a
)
SELECT a AS claim_id,
       array_agg(DISTINCT b ORDER BY b) AS alt_members
  FROM closure
 GROUP BY a;

COMMENT ON VIEW public.alternative_set IS
'Equivalence class under the symmetric closure of alternative_of. Each row '
'maps a claim_id to the sorted list of claims it is mutually-exclusive with '
'(itself excluded). Drives max-Pl combine in CDST BP.';

COMMIT;
