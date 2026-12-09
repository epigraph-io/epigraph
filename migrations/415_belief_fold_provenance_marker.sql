-- Migration 415: record WHEN a claim's cached belief was folded, and since
-- when each BBA has existed, so ruling R-80 vacates only a cache that could
-- have folded the input it now finds inadmissible (backlog d96bf019; operator
-- ruling 2026-12-08, option (b)).
--
-- ===================================================================
-- 1. WHY
-- ===================================================================
--
-- R-80 (`epigraph_engine::derivation_scope::must_vacate_cache`) writes full
-- ignorance (Bel 0, Pl 1) over a claim's cache when the claim has combine
-- inputs, none of them may enter the cache (the derivation-scope rule, R-22),
-- and the claim has a cache. The last test was "any cached belief", including
-- a cache written long before the inadmissible input existed. So when a
-- group-private believed source was wired (an edge-factor BBA) onto a claim
-- whose readers cannot read that source, the next claim-wide recompute
-- (maintenance recompute, the retraction / supersede / mark_duplicate
-- cascades, the factor backfill, a share or publicize act) replaced a
-- legitimate value with Bel 0 / Pl 1. That destroyed the value, and it told
-- the claim's readers that a hidden input had been wired.
--
-- The vacate exists for a cache that may carry a now-inadmissible input's
-- direction and weight. A cache cannot carry an input that did not exist when
-- it was written. This migration records the two times that comparison needs.
--
-- ===================================================================
-- 2. WHAT
-- ===================================================================
--
-- (a) `claims.belief_folded_at timestamptz` (nullable): when the cached
--     belief was last written. Stamped by the row trigger in (c), never by a
--     writer, so no cache writer can forget it: the owner's
--     `MassFunctionRepository::update_claim_belief`, the foreign-writer
--     definers `epigraph_foreign_belief_cache` (267's seven-argument body; the
--     367 eight-argument one delegates to it, and sets only
--     `open_world_mass` itself) and `epigraph_foreign_belief_clear` (114),
--     `clear_claim_belief`, the BP apply (`epigraph-api` `computation.rs`,
--     both UPDATEs), the CLI belief-cache restore, and any later writer. The
--     definers are therefore NOT re-stated here: the trigger runs inside the
--     definers' own UPDATE statements.
-- (b) `mass_functions.first_stored_at timestamptz NOT NULL DEFAULT now()`:
--     when the row's key was first stored. NOT `created_at`, which the BBA
--     upsert (`MassFunctionRepository::store_keyed`) resets to `NOW()`
--     whenever it rewrites a row in place with changed content: a row folded
--     while admissible, narrowed, then rewritten (an edge-factor re-wire after
--     its source's belief moved) would otherwise look newer than the cache
--     that folded it and escape the vacate. No writer sets this column; the
--     upsert never touches it, and the trigger in (d) lets it move only
--     earlier. The factor backfill's `rewire_one`, which deletes an edge's
--     rows and stores their successor from the same source, carries the
--     deleted rows' earliest `first_stored_at` onto the successor. A restore
--     from a stored row image (the dedup un-mark, the K10 sweep's undo) puts
--     the image's own time back, or its `created_at` for an image taken before
--     this migration. The retraction cascade's re-wire stores a row from a
--     DIFFERENT source (the replacement or canonical claim), which no cache
--     folded; the stale fold of the deleted row is repaired in the same act
--     (its unbacked arm treats rows the cache could not have folded as absent).
-- (c) `epigraph_stamp_belief_folded_at()`, a BEFORE row trigger on `claims`
--     for INSERT (only when a cache column is set) and for UPDATE OF
--     `belief`, `plausibility`, `pignistic_prob`, `belief_folded_at` that
--     CHANGES one of them (a rewrite of the same values is no new fold, and
--     moving the marker past an input then would re-arm a vacate for a cache
--     that never carried it): the marker becomes `clock_timestamp()`, or NULL
--     when all three cache columns are NULL after the write (a clear). `clock_timestamp()`, not
--     `now()`: the fold reads its inputs before the UPDATE, under READ
--     COMMITTED, so it can fold a row a concurrent transaction committed after
--     this transaction started; that row's `first_stored_at` (its own
--     transaction's start) is earlier than its commit, which is earlier than
--     this statement's clock. `now()` would put such a row after the marker.
--     A direct write of `belief_folded_at` is overridden the same way: the
--     column only ever moves to "now", which can only widen what the cache is
--     taken to have folded.
-- (d) `epigraph_keep_first_stored_at()`, a BEFORE row trigger on
--     `mass_functions`: an INSERT that names no time (a restore from a row
--     image without the column) or a future one is stored at `now()`, and an
--     UPDATE that moves the column LATER keeps the earlier time (`WHEN` clauses, so the
--     ordinary insert and every update that leaves the column alone run no
--     function at all).
--
-- (e) The column guards that admit only named columns on a claim UPDATE must
--     admit the marker wherever they admit the cache it dates:
--     * `epigraph_operator_team_claim_guard()` (392, AFTER UPDATE, so it sees
--       the stamped marker) admits `labels` and the belief columns for a
--       write through an operator's team grant; `belief_folded_at` joins that
--       list, or every evidence attach through the grant that moves the cache
--       would be refused `OPW01`. Re-stated below from 392 with that one
--       change (SECURITY INVOKER, as in 392).
--     * `epigraph_role_agent_write_check()` (166) is NOT re-stated: its row
--       trigger `claims_role_agent_author` is a BEFORE trigger that fires
--       before `claims_stamp_belief_folded_at_upd` (row triggers of one kind
--       fire in name order), so it never sees the stamp. Only a statement
--       that names the marker itself would trip it, and no writer does.
--
-- THE RULE (read by `DerivationScopeRepository::cache_could_have_folded`):
-- an input could have been folded by its claim's cache iff
-- `belief_folded_at IS NULL OR first_stored_at <= belief_folded_at`. A
-- narrowing after the fold (of the edge, the edge's source claim, the BBA or
-- its evidence) changes neither time, so a cache that folded an input which
-- later becomes inadmissible is still vacated (R-80's original guarantee).
-- Only an input first stored AFTER the cache was written no longer vacates it.
--
-- BACKFILL, without a single row rewrite: both columns are added with the
-- STABLE default `now()`, which PostgreSQL evaluates once and stores as the
-- columns' missing value (a catalog-only ADD COLUMN). In this one transaction
-- every existing claim and every existing BBA therefore reads the same
-- migration time M, `first_stored_at <= belief_folded_at` holds for every
-- existing pair, and every existing input vacates exactly as before. Then the
-- default is dropped on `claims`, so a claim inserted later starts with NULL
-- (no cache) unless (c) stamps it. A claim with no cache carries M too; the
-- marker is read only beside a cache. An UPDATE backfill was rejected: it
-- would fire `claims_updated_at` (bumping `updated_at` on every cached claim),
-- the atlas staleness triggers and 386's recompute queueing.
--
-- ===================================================================
-- 3. WHAT IT LEAVES
-- ===================================================================
--
--   * Caches already blanked to Bel 0 / Pl 1 by the old rule are NOT
--     repaired: that is a separate operator data step.
--   * A cache folded from an input that has since been DELETED (not
--     retracted) outside the two rewiring paths: the comparison reads the
--     claim's current inputs only, as R-80 always has.
--   * An input stored after the latest fold while inadmissible can still be
--     read as foldable by a LATER fold of other, admissible inputs (the
--     marker moves past it). Vacating then needs every admissible input to
--     go, and a claim left with no admissible input is vacated by the
--     retraction cascade anyway ("unbacked"); outside the cascade such a
--     vacate can still reveal the hidden input. Telling "existed" from
--     "was admissible when folded" needs admissibility history.
--   * The same holds for any other write that CHANGES the cache (a BP apply,
--     a restore, a refold from other inputs): the marker moves to it, and an
--     inadmissible input stored before it reads as foldable from then on.
--     That errs toward vacating, never toward keeping a fold of a hidden
--     input.
--
-- Lock: ADD COLUMN and CREATE TRIGGER take ACCESS EXCLUSIVE / SHARE ROW
-- EXCLUSIVE on `claims` and `mass_functions` for the (catalog-only) duration
-- of this transaction; `lock_timeout` bounds acquiring them.
--
-- ===================================================================
-- UNDO: `docs/runbooks/415-undo.sql`.
-- **Applied to throwaway databases only, NOT to any deployed database.**
-- ===================================================================

SET LOCAL lock_timeout = '3s';

-- The BBA column first: under autocommit (a hand-run file without `-1`) the
-- claims column's `now()` is then not earlier than the BBAs', so every
-- existing input still reads as foldable.
ALTER TABLE public.mass_functions
    ADD COLUMN IF NOT EXISTS first_stored_at timestamptz NOT NULL DEFAULT now();

COMMENT ON COLUMN public.mass_functions.first_stored_at IS
    'Migration 415 (backlog d96bf019): when this BBA key was first stored. Unlike '
    'created_at it survives an in-place rewrite, and it only ever moves earlier '
    '(trigger mass_functions_keep_first_stored_at_*). Compared with '
    'claims.belief_folded_at by the R-80 vacate.';

ALTER TABLE public.claims
    ADD COLUMN IF NOT EXISTS belief_folded_at timestamptz DEFAULT now();
ALTER TABLE public.claims
    ALTER COLUMN belief_folded_at DROP DEFAULT;

COMMENT ON COLUMN public.claims.belief_folded_at IS
    'Migration 415 (backlog d96bf019, ruling R-80 option b): when the cached belief '
    '(belief / plausibility / pignistic_prob) was last written; NULL with no cache. '
    'Stamped clock_timestamp() by trigger claims_stamp_belief_folded_at, never by a '
    'writer. An input could have been folded iff this is NULL or the input''s '
    'mass_functions.first_stored_at is not later.';

CREATE FUNCTION public.epigraph_stamp_belief_folded_at()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NEW.belief IS NULL AND NEW.plausibility IS NULL AND NEW.pignistic_prob IS NULL THEN
        NEW.belief_folded_at := NULL;
    ELSE
        NEW.belief_folded_at := pg_catalog.clock_timestamp();
    END IF;
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_stamp_belief_folded_at() FROM PUBLIC;

COMMENT ON FUNCTION public.epigraph_stamp_belief_folded_at() IS
    'Migration 415: stamps claims.belief_folded_at with clock_timestamp() on every write '
    'of the cached belief (NULL when the cache is cleared). The one marker writer.';

CREATE TRIGGER claims_stamp_belief_folded_at_ins
    BEFORE INSERT ON public.claims
    FOR EACH ROW
    WHEN (NEW.belief IS NOT NULL OR NEW.plausibility IS NOT NULL
          OR NEW.pignistic_prob IS NOT NULL OR NEW.belief_folded_at IS NOT NULL)
    EXECUTE FUNCTION public.epigraph_stamp_belief_folded_at();
CREATE TRIGGER claims_stamp_belief_folded_at_upd
    BEFORE UPDATE OF belief, plausibility, pignistic_prob, belief_folded_at ON public.claims
    FOR EACH ROW
    WHEN (NEW.belief IS DISTINCT FROM OLD.belief
          OR NEW.plausibility IS DISTINCT FROM OLD.plausibility
          OR NEW.pignistic_prob IS DISTINCT FROM OLD.pignistic_prob
          OR NEW.belief_folded_at IS DISTINCT FROM OLD.belief_folded_at)
    EXECUTE FUNCTION public.epigraph_stamp_belief_folded_at();

CREATE FUNCTION public.epigraph_keep_first_stored_at()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        NEW.first_stored_at := OLD.first_stored_at;
    ELSE
        NEW.first_stored_at := pg_catalog.now();
    END IF;
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_keep_first_stored_at() FROM PUBLIC;

COMMENT ON FUNCTION public.epigraph_keep_first_stored_at() IS
    'Migration 415: mass_functions.first_stored_at only moves earlier; a missing or future '
    'time on INSERT becomes now(), a later time on UPDATE keeps the old one.';

CREATE TRIGGER mass_functions_keep_first_stored_at_ins
    BEFORE INSERT ON public.mass_functions
    FOR EACH ROW
    WHEN (NEW.first_stored_at IS NULL OR NEW.first_stored_at > now())
    EXECUTE FUNCTION public.epigraph_keep_first_stored_at();
CREATE TRIGGER mass_functions_keep_first_stored_at_upd
    BEFORE UPDATE OF first_stored_at ON public.mass_functions
    FOR EACH ROW
    WHEN (NEW.first_stored_at > OLD.first_stored_at)
    EXECUTE FUNCTION public.epigraph_keep_first_stored_at();

-- (e) 392's operator-team column guard, with `belief_folded_at` admitted beside
-- the cache columns it dates. Otherwise 392's body, unchanged.
CREATE OR REPLACE FUNCTION public.epigraph_operator_team_claim_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_changed text;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname = 'epigraph_app') THEN
        RETURN NULL;
    END IF;
    -- Only a statement issued as the application role: a maintenance-owned
    -- definer frame runs as its owner, and a superuser or maintenance session
    -- is the admin path.
    IF NOT pg_catalog.pg_has_role(current_user, 'epigraph_app', 'USAGE')
       OR EXISTS (SELECT 1 FROM pg_catalog.pg_roles r
                   WHERE r.rolname = current_user AND r.rolsuper) THEN
        RETURN NULL;
    END IF;
    -- The stamp's own write set admitted it: a writer's update, unchanged.
    IF NEW.owner_group_id = ANY (public.epigraph_writable_groups()) THEN
        RETURN NULL;
    END IF;
    -- A claim outside every team the arm reaches was not admitted by it (a
    -- policy this file does not own did, e.g. a deployed legacy `*_privacy`
    -- policy): not this guard's. The NULL-classes call ignores 370's scopes,
    -- so it covers every group any arm of this file can admit.
    IF NOT (NEW.owner_group_id = ANY (public.epigraph_session_operator_teams(NULL::text[]))) THEN
        RETURN NULL;
    END IF;
    -- 370's scopes, while armed: a truth or belief change of a claim this arm
    -- covers needs a declared evidence_write or edge_write scope (section 4).
    -- Disarmed, or a claim outside the operator's teams: not this guard's.
    IF (NEW.truth_value, NEW.belief, NEW.plausibility, NEW.mass_on_empty, NEW.mass_on_missing,
        NEW.open_world_mass, NEW.pignistic_prob, NEW.beta_alpha, NEW.beta_beta,
        NEW.belief_frame_id, NEW.classification)
       IS DISTINCT FROM
       (OLD.truth_value, OLD.belief, OLD.plausibility, OLD.mass_on_empty, OLD.mass_on_missing,
        OLD.open_world_mass, OLD.pignistic_prob, OLD.beta_alpha, OLD.beta_beta,
        OLD.belief_frame_id, OLD.classification)
       AND COALESCE((SELECT a.armed FROM public.agent_scope_arming a WHERE a.singleton),
                    false)
       AND NEW.owner_group_id = ANY (public.epigraph_session_operator_teams(NULL::text[]))
       AND NOT (NEW.owner_group_id = ANY (public.epigraph_session_operator_teams(
                    ARRAY['evidence_write', 'edge_write']))) THEN
        RAISE EXCEPTION 'OPW02: claim %''s truth or belief is written through its operator''s '
                        'team grant, and with agent scopes armed that needs a live declared '
                        'evidence_write or edge_write scope in the claim''s group; nothing was '
                        'written', NEW.id
            USING ERRCODE = '42501',
                  HINT = 'A maintenance session declares a scope with '
                         'epigraph_agent_scope_grant.';
    END IF;
    SELECT pg_catalog.string_agg(n.key, ', ' ORDER BY n.key) INTO v_changed
      FROM pg_catalog.jsonb_each(pg_catalog.to_jsonb(NEW)) n
      JOIN pg_catalog.jsonb_each(pg_catalog.to_jsonb(OLD)) o ON o.key = n.key
     WHERE n.value IS DISTINCT FROM o.value
       AND n.key NOT IN ('labels', 'updated_at', 'truth_value', 'belief', 'plausibility',
                         'mass_on_empty', 'mass_on_missing', 'open_world_mass',
                         'pignistic_prob', 'beta_alpha', 'beta_beta', 'belief_frame_id',
                         'classification', 'belief_folded_at');
    IF v_changed IS NULL THEN
        RETURN NULL;
    END IF;
    RAISE EXCEPTION 'OPW01: claim % is written through its operator''s team grant, which '
                    'admits labels and belief only; % changed; nothing was written', NEW.id,
                    v_changed
        USING ERRCODE = '42501',
              HINT = 'Only a writer of the claim''s group changes its other columns.';
END $$;

REVOKE EXECUTE ON FUNCTION public.epigraph_operator_team_claim_guard() FROM PUBLIC;
