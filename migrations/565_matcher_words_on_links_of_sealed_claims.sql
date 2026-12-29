-- 565: take the matcher's words off the links of claims that are sealed when this
-- file runs (wave F1, item E-5).
--
-- ===================================================================
-- 1. WHAT THIS FILE DOES
-- ===================================================================
--
-- One UPDATE of `edges`. A link that the cross-source matcher wrote copies the
-- verifier's rationale into its properties, and older ones carry in `features`
-- the notes `verdict_basis`, `declined_basis` and `failed_basis`, which hold a
-- digest of the claims' text. A seal takes them off (`epigraph_db`,
-- `match_candidate.rs::clear_link_words_conn`). This file does the same to the
-- links about claims that are sealed already, as 542 did to the candidates.
--
-- A link is about a sealed claim when the claim is one of its ends, or when its
-- `candidate_id` names a candidate of the claim: a supersession or a merge moves a
-- link to another claim. The attestation of a changed link (`signature`,
-- `signer_id`, `content_hash`) goes too: it was made over the words.
--
-- ===================================================================
-- 2. NOT CHANGED HERE
-- ===================================================================
--
-- * A link's ids, scores, verdict and `decided_by`, its ends, audience and dates.
-- * A link without the matcher's `source`, and one that holds none of the words.
-- * Any function, trigger, policy or grant.
--
-- ===================================================================
-- 3. DEPLOY AND UNDO
-- ===================================================================
--
-- ORDER: none against other migrations or the binaries. An older binary's seal
-- leaves the words on the links: run this file again after one. It is safe to run
-- again at any time. It locks only the rows it changes. It refuses (55000, nothing
-- changed) a login that row security filters, which would miss rows in silence.
-- Undo: `docs/runbooks/565-undo.sql` changes nothing, since nothing keeps the words.
-- **Applied to throwaway databases only.**
SET LOCAL lock_timeout = '3s';
-- 001's dump header leaves `row_security = off` on a runner session, under which a
-- trigger of `edges` that runs as `epigraph_maintenance` raises.
SELECT pg_catalog.set_config('row_security', 'on', true);

DO $$ BEGIN
    IF (pg_catalog.row_security_active('public.edges')
        OR pg_catalog.row_security_active('public.claim_encryption')
        OR pg_catalog.row_security_active('public.match_candidates'))
       AND NOT public.epigraph_bypass() THEN
        RAISE EXCEPTION '565: row security filters this login; run it as a superuser. Nothing '
                        'was changed'
              USING ERRCODE = '55000';
    END IF;
END $$;

UPDATE public.edges e
   SET properties = (e.properties - 'verifier_rationale')
           || CASE WHEN jsonb_typeof(e.properties -> 'features') = 'object'
                   THEN jsonb_build_object('features', (e.properties -> 'features')
                            - ARRAY['verdict_basis', 'declined_basis', 'failed_basis'])
                   ELSE '{}'::jsonb END,
       signature = NULL, signer_id = NULL, content_hash = NULL
 WHERE e.id IN (SELECT s.id FROM public.claim_encryption ce
                  JOIN public.edges s ON s.source_id = ce.claim_id AND s.source_type = 'claim'
                UNION
                SELECT t.id FROM public.claim_encryption ce
                  JOIN public.edges t ON t.target_id = ce.claim_id AND t.target_type = 'claim'
                UNION
                SELECT c.id FROM public.claim_encryption ce
                  JOIN public.match_candidates m ON m.claim_a = ce.claim_id
                                                 OR m.claim_b = ce.claim_id
                  JOIN public.edges c ON c.properties @> jsonb_build_object('candidate_id', m.id))
   AND e.properties ->> 'source' = 'cross_source_matcher'
   AND (e.properties ->> 'verifier_rationale' IS NOT NULL
        OR (jsonb_typeof(e.properties -> 'features') = 'object'
            AND e.properties -> 'features'
                ?| ARRAY['verdict_basis', 'declined_basis', 'failed_basis']));
