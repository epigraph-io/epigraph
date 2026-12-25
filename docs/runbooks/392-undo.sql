-- ===================================================================
-- 392-undo.sql: take migration 392 (an operated agent's inherited team
-- writer grant for evidence, label and edge writes; backlog bc68d4f8) back
-- out, in ONE transaction, on the migration (superuser or maintenance) DSN.
--
-- WHAT IT DOES: drops the ten `*_operator_team_insert` /
-- `*_operator_team_update` policies, the `claims_operator_team_columns` and
-- `mass_functions_operator_team_source` triggers and the three functions 392
-- created (`epigraph_session_operator_teams(text[])`,
-- `epigraph_operator_team_claim_guard()`, `epigraph_operator_team_bba_guard()`).
-- 392 restated no other function and changed no other policy, so nothing is
-- restored.
--
-- WHAT IT LEAVES: every row an operated agent wrote through the arm (its
-- evidence, edges, BBAs, belief rows and label changes stay, owned by the
-- team as before); 392's `_sqlx_migrations` row; delete it as well if 392 is
-- to be re-applied by `epigraph-migrate`:
--   DELETE FROM _sqlx_migrations WHERE version = 392;
--
-- WHAT UNDOING RE-OPENS: an operated agent with no membership of its own in
-- its operator's team is refused (`not_writer`) every evidence, label and
-- edge write on that team's claims again. Re-add any bridge membership the
-- agents need BEFORE running this.
--
-- ORDER: after docs/runbooks/469-undo.sql (itself after 484's and 479's undos),
-- and with binaries built with 469
-- rolled back first: their attach path (`foreign_attach.rs`) calls
-- `epigraph_session_operator_teams`, which this file drops.
--
-- Idempotent: a second run changes nothing.
-- ===================================================================

BEGIN;
SET LOCAL lock_timeout = '3s';

DROP POLICY IF EXISTS evidence_operator_team_insert ON public.evidence;
DROP POLICY IF EXISTS edges_operator_team_insert ON public.edges;
DROP POLICY IF EXISTS mass_functions_operator_team_insert ON public.mass_functions;
DROP POLICY IF EXISTS mass_functions_operator_team_update ON public.mass_functions;
DROP POLICY IF EXISTS ds_bayesian_divergence_operator_team_insert
    ON public.ds_bayesian_divergence;
DROP POLICY IF EXISTS claim_frames_operator_team_insert ON public.claim_frames;
DROP POLICY IF EXISTS ds_combined_beliefs_operator_team_insert ON public.ds_combined_beliefs;
DROP POLICY IF EXISTS claims_operator_team_update ON public.claims;
DROP POLICY IF EXISTS claim_frames_operator_team_update ON public.claim_frames;
DROP POLICY IF EXISTS ds_combined_beliefs_operator_team_update ON public.ds_combined_beliefs;

DROP TRIGGER IF EXISTS claims_operator_team_columns ON public.claims;
DROP TRIGGER IF EXISTS mass_functions_operator_team_source ON public.mass_functions;
DROP FUNCTION IF EXISTS public.epigraph_operator_team_claim_guard();
DROP FUNCTION IF EXISTS public.epigraph_operator_team_bba_guard();
DROP FUNCTION IF EXISTS public.epigraph_session_operator_teams(text[]);

COMMIT;
