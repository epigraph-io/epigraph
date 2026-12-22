-- 438: a `CORROBORATED` edge is written FROM the session's own principal, and
-- the relation is registered (backlog 99569e93).
--
-- ===================================================================
-- 1. WHY
-- ===================================================================
--
-- `agent -CORROBORATED-> claim` records that the agent said again what a
-- claim already says, without writing or restating it. Three acts write it:
-- an MCP content-hash dedup hit (`submit_claim` / `memorize` /
-- `batch_submit_claims`), an MCP novelty-gate attach and an author's REST
-- `POST /api/v1/claims` re-submit. Every generic edge writer and every ingest
-- refuses the name in any spelling (COR01), but that reservation is the
-- application's alone: a raw INSERT, or an UPDATE of the relationship or the
-- source, could record a corroboration by anybody. This is the database half,
-- as 391 is for `AUTHORED`.
--
-- ===================================================================
-- 2. THE GUARD (`edges_corroborated_source_guard`, `..._update`)
-- ===================================================================
--
-- One SECURITY INVOKER trigger function of its own (391's is not re-stated),
-- on two row triggers keyed by WHEN on `upper(relationship) =
-- 'CORROBORATED'`, so no other edge write runs any code. The claim -> claim
-- evidence relationship `corroborates` is another name and is not judged.
--
--   (a) A STAMPED session (`epigraph_principal_id()` is set) writes only
--       `<its principal> (agent) -CORROBORATED-> (claim)`, in exactly that
--       spelling. All three acts write exactly this: each runs in a
--       transaction stamped with the agent it credits. Two of 391's arms are
--       therefore absent on purpose: an agent the principal operates, and the
--       claim's own recorded author. No act writes either.
--   (b) An UNSTAMPED session writes one only when it is privileged
--       (`epigraph_bypass()`: a maintenance member or a superuser), e.g. an
--       operator runbook. An unstamped application session is refused.
--
-- The stamp is judged BEFORE the login (391 asks the login first): a stamped
-- session on a privileged login is held to (a) like any other.
--
-- INSERT AND UPDATE. The update trigger judges an UPDATE that turns a row
-- into such an edge or moves one (`source_id`, `source_type`, `target_id`,
-- `target_type`, `relationship`). Retracting an edge or putting it back in
-- force (`valid_to`), its other `properties`, its signature columns and its
-- tenancy columns change none of these and are never judged, whoever wrote
-- the edge. The supersede, dedup and merge cascades leave an agent's
-- CORROBORATED edge on the claim it names, so they never reach the guard.
--
-- WHAT REMAINS FORGEABLE. The database cannot see that a re-assertion
-- happened, and no setting is accepted as proof of it: a login that can write
-- edges can set any setting, so a marker would prove nothing. So:
--   * a principal can, by raw SQL, write its OWN edge onto a claim it can
--     reference, or re-target its own edge, with no submission beside it. The
--     edge names its true writer, carries no belief and gives no credit of
--     authorship and no control;
--   * `epigraph.principal_id` is itself a setting. Whoever holds the
--     application login can stamp any principal, for this as for every rule
--     keyed on the principal.
--
-- COR02 is raised as 42501 and names the principal, the edge's source, its
-- relationship and the target's type, never the target's id. On an INSERT all
-- are the caller's own words; on an UPDATE those it does not set come from the
-- stored row, which row security already lets the caller update. No node is
-- looked up. `refusal_codes.rs` registers it as a guard refusal (REST 403, MCP
-- the coded text).
--
-- Shape: 391's (plpgsql, SECURITY INVOKER, `pg_catalog, pg_temp`, every name
-- schema-qualified, EXECUTE revoked from PUBLIC, not re-owned).
--
-- ===================================================================
-- 3. THE REGISTRY ROW
-- ===================================================================
--
-- `relation_registry` gains `CORROBORATED` (agent -> claim, belief-neutral,
-- no PROV-O term, a structural verb, endpoint types enforced), equal to the
-- entry in `epigraph_core::relation_registry::REGISTRY`. No writer takes the
-- table as an allow-list, so registering the verb opens it to nobody.
--
-- ===================================================================
-- 4. EXISTING ROWS
-- ===================================================================
--
-- Untouched, and NO BACKFILL: re-assertions recorded as `AUTHORED` before the
-- verb existed stay `AUTHORED`.
--
-- UNDO: docs/runbooks/438-undo.sql
SET LOCAL lock_timeout = '3s';

CREATE OR REPLACE FUNCTION public.epigraph_edges_corroborated_source_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_principal uuid := public.epigraph_principal_id();
BEGIN
    IF v_principal IS NOT NULL THEN
        -- (a) the act's shape, from the principal itself, whatever the login.
        IF NEW.source_type = 'agent' AND NEW.source_id = v_principal
           AND NEW.target_type = 'claim' AND NEW.relationship = 'CORROBORATED' THEN
            RETURN NEW;
        END IF;
    ELSIF public.epigraph_bypass() THEN
        -- (b) an unstamped maintenance session.
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'COR02: a CORROBORATED edge records that the writing agent re-asserted a '
                    'claim, so a session writes it only from the agent it writes as (%) onto a '
                    'claim, spelled CORROBORATED; this one is % from % % onto a % and nothing '
                    'was written',
                    COALESCE(v_principal::text, 'no principal'), NEW.relationship,
                    NEW.source_type, NEW.source_id, NEW.target_type
        USING ERRCODE = '42501',
              HINT = 'CORROBORATED is written by the act that re-asserts the claim (a '
                     'submit_claim, memorize or POST /api/v1/claims re-submit, or a '
                     'novelty-gate attach), never by a generic edge writer.';
END $$;
REVOKE ALL ON FUNCTION public.epigraph_edges_corroborated_source_guard() FROM PUBLIC;
COMMENT ON FUNCTION public.epigraph_edges_corroborated_source_guard() IS
    'Migration 438 (backlog 99569e93): a stamped session inserts, re-labels or re-points a CORROBORATED '
    'edge only as its own principal -> claim; an unstamped one only when privileged; COR02 '
    '(42501) otherwise. It binds who, not whether a re-assertion happened. See the header.';

DROP TRIGGER IF EXISTS edges_corroborated_source_guard ON public.edges;
CREATE TRIGGER edges_corroborated_source_guard
    BEFORE INSERT ON public.edges
    FOR EACH ROW
    WHEN (pg_catalog.upper(NEW.relationship) = 'CORROBORATED')
    EXECUTE FUNCTION public.epigraph_edges_corroborated_source_guard();

DROP TRIGGER IF EXISTS edges_corroborated_source_guard_update ON public.edges;
CREATE TRIGGER edges_corroborated_source_guard_update
    BEFORE UPDATE OF source_id, source_type, target_id, target_type, relationship
    ON public.edges
    FOR EACH ROW
    WHEN (pg_catalog.upper(NEW.relationship) = 'CORROBORATED'
          AND (NEW.source_id IS DISTINCT FROM OLD.source_id
               OR NEW.source_type IS DISTINCT FROM OLD.source_type
               OR NEW.target_id IS DISTINCT FROM OLD.target_id
               OR NEW.target_type IS DISTINCT FROM OLD.target_type
               OR NEW.relationship IS DISTINCT FROM OLD.relationship))
    EXECUTE FUNCTION public.epigraph_edges_corroborated_source_guard();

INSERT INTO public.relation_registry
    (relationship, domain_types, range_types, moves_belief, prov_term, verb_event,
     enforced_on_write)
VALUES
    ('CORROBORATED', ARRAY['agent'], ARRAY['claim'], false, NULL, true, true);
