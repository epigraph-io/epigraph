-- 542: a match candidate holds none of the matcher's words about a sealed claim.
--
-- ===================================================================
-- 1. WHAT THIS FILE DOES
-- ===================================================================
--
-- `match_candidates.verifier_rationale` is written by the verifier from the text
-- of both claims of the pair, and three notes in `features` (`verdict_basis`,
-- `declined_basis`, `failed_basis`) carry a digest of that text. A seal clears
-- them on every candidate of the claims it seals (`epigraph_db`,
-- `MatchCandidateRepo::clear_words_of_sealed_conn`):
--
--   * the rationale and `verdict_basis` go;
--   * `declined_basis` and `failed_basis` stay, with an empty digest, the latter
--     with its count and time. They say that the verifier gave no verdict, and a
--     promotion is refused while one is there; that holds after a seal too.
--
-- This file covers the writes a seal cannot see:
--
--   1. `epigraph_match_candidate_sealed_words()`, a trigger function: when either
--      claim of the pair carries ciphertext, the row is stored so.
--   2. `match_candidate_sealed_words`, BEFORE INSERT OR UPDATE OF
--      verifier_rationale, features, claim_a, claim_b FOR EACH ROW, only when the
--      new row holds a rationale, a verdict's note or a digest.
--   3. One UPDATE that does the same to the candidates of claims that are sealed
--      already. A second run changes no row.
--
-- The write is not refused: the verdict, the score, the status and the scorer's
-- features are stored as before, and the caller learns nothing about the claim.
--
-- WHY A DEFINER BODY. The matcher need not be able to read `claim_encryption`
-- (its row security is keyed on the ciphertext's group), so an invoker body
-- could pass by not seeing the row. Owned by `epigraph_maintenance`, as 477's.
-- A trigger function cannot be called directly and firing it needs no EXECUTE.
--
-- LOCKS. `FOR KEY SHARE` is the lock the row's foreign keys take on the same two
-- claims; it waits for a seal, which holds the claim `FOR UPDATE`, and a seal
-- waits for it. For an INSERT it comes before the candidate row's lock (a BEFORE
-- INSERT trigger runs before `ON CONFLICT` locks the existing row), which is the
-- seal's order: claims, then candidates. The condition on the trigger keeps the
-- seal's own clearing, and every write that leaves a row without words, from
-- taking the claims' locks; a promotion, a rejection and a retirement write
-- neither column and do not fire it. The order is the other way round only for an
-- upsert that brings no words onto a row that has some: the conflict locks the
-- row, and the words it keeps then fire the trigger. Meeting a seal, it can
-- deadlock, and PostgreSQL fails one of the two. No writer does that; the contract
-- is stated at `MatchCandidateRepo::upsert_conn`.
--
-- ===================================================================
-- 2. WHAT IT DOES NOT CHANGE
-- ===================================================================
--
-- * Edges. What a matcher link already says stays on it, as the preview of a
--   seal states for every link of the claim.
-- * An unseal: it does not bring the words back. The next run that asks about the
--   pair stores new ones.
--
-- ===================================================================
-- 3. DEPLOY
-- ===================================================================
--
-- Either order with the binaries; with an older one the trigger alone holds, so a
-- seal by it leaves the words that were there. Run the UPDATE below again after
-- such a seal. CREATE TRIGGER takes SHARE ROW EXCLUSIVE on `match_candidates`:
-- the matcher and the review queue's writers wait until this commits, readers do
-- not. `lock_timeout` is 3s. The UPDATE reads `match_candidates` by its two claim
-- columns, once per sealed claim. Undo: `docs/runbooks/542-undo.sql`; it does not
-- bring words back.

SET LOCAL lock_timeout = '3s';

-- New, with no predecessor: plain CREATE, so a name already taken fails the
-- migration instead of being replaced.
CREATE FUNCTION public.epigraph_match_candidate_sealed_words()
RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    -- In id order, as a seal takes them.
    PERFORM 1 FROM public.claims c
      WHERE c.id IN (NEW.claim_a, NEW.claim_b)
      ORDER BY c.id FOR KEY SHARE;
    -- A separate statement on purpose: it must see a seal that committed while
    -- the one above waited.
    IF EXISTS (SELECT 1 FROM public.claim_encryption ce
                WHERE ce.claim_id IN (NEW.claim_a, NEW.claim_b)) THEN
        NEW.verifier_rationale := NULL;
        NEW.features := NEW.features
            - ARRAY['verdict_basis', 'declined_basis', 'failed_basis']
            || CASE WHEN NEW.features ? 'declined_basis'
                    THEN '{"declined_basis": ""}'::jsonb ELSE '{}'::jsonb END
            || CASE WHEN NEW.features ? 'failed_basis'
                    THEN jsonb_build_object('failed_basis', jsonb_strip_nulls(jsonb_build_object(
                            'digest', '',
                            'runs', NEW.features -> 'failed_basis' -> 'runs',
                            'at', NEW.features -> 'failed_basis' -> 'at')))
                    ELSE '{}'::jsonb END;
    END IF;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION public.epigraph_match_candidate_sealed_words() FROM PUBLIC;
COMMENT ON FUNCTION public.epigraph_match_candidate_sealed_words() IS
    'Migration 542: stores a match candidate without the verifier''s words and the digests in '
    'its notes when one of its claims is sealed, after waiting for a seal in progress.';

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_match_candidate_sealed_words() '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 542 trigger '
                     'body stays owned by the migration runner.';
    END IF;
END $$;

CREATE TRIGGER match_candidate_sealed_words
    BEFORE INSERT OR UPDATE OF verifier_rationale, features, claim_a, claim_b
    ON public.match_candidates
    FOR EACH ROW
    WHEN (NEW.verifier_rationale IS NOT NULL
          OR NEW.features ? 'verdict_basis'
          OR NEW.features ->> 'declined_basis' <> ''
          OR NEW.features -> 'failed_basis' ->> 'digest' <> '')
    EXECUTE FUNCTION public.epigraph_match_candidate_sealed_words();

UPDATE public.match_candidates m
   SET verifier_rationale = NULL,
       features = m.features
           - ARRAY['verdict_basis', 'declined_basis', 'failed_basis']
           || CASE WHEN m.features ? 'declined_basis'
                   THEN '{"declined_basis": ""}'::jsonb ELSE '{}'::jsonb END
           || CASE WHEN m.features ? 'failed_basis'
                   THEN jsonb_build_object('failed_basis', jsonb_strip_nulls(jsonb_build_object(
                           'digest', '',
                           'runs', m.features -> 'failed_basis' -> 'runs',
                           'at', m.features -> 'failed_basis' -> 'at')))
                   ELSE '{}'::jsonb END
 WHERE m.id IN (SELECT a.id FROM public.claim_encryption ce
                  JOIN public.match_candidates a ON a.claim_a = ce.claim_id
                UNION
                SELECT b.id FROM public.claim_encryption ce
                  JOIN public.match_candidates b ON b.claim_b = ce.claim_id)
   AND (m.verifier_rationale IS NOT NULL
        OR m.features ? 'verdict_basis'
        OR m.features ->> 'declined_basis' <> ''
        OR m.features -> 'failed_basis' ->> 'digest' <> '');
