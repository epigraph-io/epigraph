-- 367_foreign_belief_cache_open_world_mass.sql
-- A non-owner's belief-cache write carries the fold's open-world mass into
-- `claims.open_world_mass` (backlog 9ad84331).
--
-- ===================================================================
-- 1. WHY
-- ===================================================================
--
-- `claims.open_world_mass` (001, `double precision DEFAULT 0.0 NOT NULL`) is
-- read by the sheaf diagnostics and, through `epigraph-engine`
-- `edge_factor::restrict_edge_source`, by edge restriction, the factor
-- backfill and the cache-owner audit, but nothing wrote it: every claim reads
-- 0. From this change every DS cache writer stores it beside `mass_on_missing`:
-- `MassFunctionRepository::update_claim_belief` sets it on the owner's UPDATE,
-- and a non-owner's write of a public claim goes through the definer below.
--
-- The value is `epigraph_ds::measures::open_world_mass` of the fold: the mass
-- on EVERY complement focal element, conflict divided out as Bel/Pl divide it.
-- That is not `mass_on_missing` (`m(Ω, ~)` alone), which leaves out `(∅, ~)`
-- and the complement of a proper subset (e.g. `~{FALSE}`).
--
-- ===================================================================
-- 2. WHAT IT DOES
-- ===================================================================
--
--   ADDS `public.epigraph_foreign_belief_cache(uuid, double precision x5,
--   uuid, double precision)`: the seven-argument definer's arguments plus
--   `p_open_world_mass`. SECURITY DEFINER, VOLATILE, owner
--   `epigraph_maintenance`, 172's form (`search_path = pg_catalog, pg_temp`,
--   every name qualified); EXECUTE revoked from PUBLIC, granted to
--   `epigraph_app` and `epigraph_maintenance` (the seven-argument one's
--   grants). It
--     * refuses (22023, FA09, nothing written) an open-world mass that is
--       NULL, NaN or outside [0, 1]: the column has no CHECK, and the app
--       role can call the definer directly;
--     * delegates to the SEVEN-argument definer (267's body, unchanged), so
--       every rule of the non-owner write -- refresh on the recorded frame,
--       seed on `binary_truth`, 243's re-point, the FA05 ordering refusal,
--       its audit row -- is that one's;
--     * when (and only when) that one wrote the cache (returned 1), sets
--       `open_world_mass`, and when the value changed records one more
--       `claims.foreign_aggregate_write` row, action
--       `belief_cache_open_world`, with the old and new value;
--     * returns what the delegate returned.
--
--   The seven-argument definer is left exactly as 267 stated it: a binary
--   older than this change keeps writing through it (without the open-world
--   mass) until it is replaced, and no md5 precondition on its body changes.
--
-- ===================================================================
-- 3. WHAT IT LEAVES
-- ===================================================================
--
--   * Every existing claim's `open_world_mass` (0). A belief recompute after
--     the binaries are deployed fills it.
--   * Edge restriction: it reads a stored value as 0, closed-world, as before
--     (`edge_factor::EDGE_RESTRICTION_READS_OPEN_WORLD` is false). CDST Pl
--     leaves complement mass out, so it already reads as FALSE, and an edge
--     BBA's `m(Ω, ~)` is normalised away as conflict against the target, so
--     taking the stored value would make such edges more assertive, not more
--     ignorant. Writing the column moves no served belief through an edge.
--   * `epigraph_foreign_belief_clear(uuid)`: a non-owner's clear leaves the
--     column. Every reader takes it only beside a non-NULL cached value
--     (belief and plausibility for edge restriction, the factor backfill and
--     the cache-owner audit; `pignistic_prob` for the sheaf reads), all of
--     which a clear sets NULL, and the next cache write overwrites it.
--   * The belief-cache snapshot / wave-restore tool (`epigraph-cli`
--     `belief_cache.rs`) records and restores seven cache columns, not this
--     one: restoring a recompute wave puts belief back and leaves the
--     open-world mass the wave wrote (README entry 367); with the edge reader
--     closed-world only the sheaf diagnostics see that leftover.
--
-- ===================================================================
-- UNDO: `docs/runbooks/367-undo.sql`.
-- **Applied to throwaway databases only, NOT to any deployed database.**
-- ===================================================================

SET LOCAL lock_timeout = '3s';

CREATE FUNCTION public.epigraph_foreign_belief_cache(
    p_claim uuid, p_belief double precision, p_plausibility double precision,
    p_mass_on_empty double precision, p_pignistic_prob double precision,
    p_mass_on_missing double precision, p_belief_frame_id uuid,
    p_open_world_mass double precision)
RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_written integer; v_before double precision;
BEGIN
    IF p_open_world_mass IS NULL
       OR p_open_world_mass = 'NaN'::double precision
       OR p_open_world_mass < 0.0 OR p_open_world_mass > 1.0 THEN
        RAISE EXCEPTION 'FA09: open-world mass % is not in [0, 1]; nothing was written',
            p_open_world_mass
            USING ERRCODE = '22023';
    END IF;
    v_written := public.epigraph_foreign_belief_cache(
        p_claim, p_belief, p_plausibility, p_mass_on_empty, p_pignistic_prob,
        p_mass_on_missing, p_belief_frame_id);
    IF v_written IS DISTINCT FROM 1 THEN
        RETURN v_written;
    END IF;
    SELECT c.open_world_mass INTO v_before FROM public.claims c WHERE c.id = p_claim;
    IF v_before IS DISTINCT FROM p_open_world_mass THEN
        UPDATE public.claims SET open_world_mass = p_open_world_mass WHERE id = p_claim;
        PERFORM public.epigraph_foreign_aggregate_audit(
            p_claim, public.epigraph_foreign_aggregate_target(p_claim),
            'belief_cache_open_world',
            pg_catalog.jsonb_build_object('open_world_mass', v_before),
            pg_catalog.jsonb_build_object('open_world_mass', p_open_world_mass));
    END IF;
    RETURN v_written;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_foreign_belief_cache(
    uuid, double precision, double precision, double precision, double precision,
    double precision, uuid, double precision) FROM PUBLIC;

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_foreign_belief_cache(uuid, double precision, '
                'double precision, double precision, double precision, double precision, uuid, '
                'double precision) OWNER TO epigraph_maintenance';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_foreign_belief_cache(uuid, '
                'double precision, double precision, double precision, double precision, '
                'double precision, uuid, double precision) TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 367 function '
                     'body stays owned by the migration runner.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_foreign_belief_cache(uuid, '
                'double precision, double precision, double precision, double precision, '
                'double precision, uuid, double precision) TO epigraph_app';
    END IF;
END $$;

COMMENT ON FUNCTION public.epigraph_foreign_belief_cache(
    uuid, double precision, double precision, double precision, double precision,
    double precision, uuid, double precision) IS
    'A non-owner''s belief-cache write of a public claim WITH its open-world mass '
    '(backlog 9ad84331): delegates to the seven-argument definer and, when that one '
    'wrote the cache, sets claims.open_world_mass (audited when it changed). '
    'Refuses a value that is NULL, NaN or outside [0, 1] (FA09). Migration 367.';
