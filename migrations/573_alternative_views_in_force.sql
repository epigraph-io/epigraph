-- 573: the view `alternative_set` leaves out a retired `alternative_of` link.
--
-- WHY. An edge whose `valid_to` has passed is retired. Belief propagation
-- groups alternatives by the links in force
-- (`FactorRepository::bp_alternative_sets`); the view still grouped by every
-- link, so the two disagreed about a pair whose link was retired.
--
-- WHAT THIS FILE DOES
--   Re-states 042's view with one condition in both arms of `pairs`: the link
--   is in force. `alt_set_decisions` (043) reads `alternative_set`, so it
--   follows without a change.
--
-- NOT CHANGED HERE
--   * The columns, the closure and the owner. `security_invoker` (077) is named
--     in the statement because a replace clears an option it does not name.
--   * 042's unique index on the pair: a retired link still occupies its pair.
--
-- LOCK: ACCESS EXCLUSIVE on the view, for the replace only.
-- UNDO: `docs/runbooks/573-undo.sql`.

SET LOCAL lock_timeout = '3s';

CREATE OR REPLACE VIEW public.alternative_set WITH (security_invoker = true) AS
WITH RECURSIVE pairs AS (
  SELECT source_id AS a, target_id AS b
    FROM public.edges WHERE relationship = 'alternative_of'
     AND (valid_to IS NULL OR valid_to > now())
  UNION
  SELECT target_id, source_id
    FROM public.edges WHERE relationship = 'alternative_of'
     AND (valid_to IS NULL OR valid_to > now())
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
'Equivalence class under the symmetric closure of the alternative_of links in force. Each row '
'maps a claim_id to the sorted list of claims it is mutually-exclusive with '
'(itself excluded). The class max-Pl combine in CDST BP groups by.';
