-- 564: a resolution that a seal blanks keeps only the server's two labels (wave F1, item 239).
--
-- ===================================================================
-- 1. THE RULE
-- ===================================================================
--
-- When a claim is sealed, `epigraph_resolution_scrub()` (471) blanks every
-- resolution about it that has no ciphertext of its own: content, digest,
-- signature, vectors, properties, versions, evidence and traces. The labels of
-- the resolution stayed. Of those, the ones its author or anyone else set now go
-- as well, as the labels of the sealed claim itself do. Nothing keeps a copy: a
-- blanked resolution is not brought back by an unseal, and neither are they.
--
-- `resolution` and `telemetry` stay. The server sets both on every resolution, so
-- they say nothing of its text, and `telemetry` is what keeps a claim out of the
-- embedding queue, and so of recall by meaning, and out of the decomposition
-- queue: without it the body `[sealed:x...]` would be embedded. They are written
-- whatever the row had, so a blanked resolution that had lost one is kept out as
-- well.
--
-- ===================================================================
-- 2. NOT CHANGED HERE
-- ===================================================================
--
-- * Which resolutions a seal blanks, and everything else 471's body does:
--   statement for statement.
-- * A resolution that carries ciphertext of its own. Its labels are in it.
-- * A resolution that a seal blanked before this migration keeps the labels it
--   has. This file changes no row.
-- * What says that a claim is a resolution: the `claim_resolutions` row. The
--   label `resolution` is read only when that row is first written.
--
-- ===================================================================
-- 3. DEPLOY AND UNDO
-- ===================================================================
--
-- ORDER: after 471; none against the binaries. The precondition refuses (55000)
-- over any body but 471's. No table is locked, no row is read. CREATE OR REPLACE
-- keeps the owner (`epigraph_maintenance`) and the ACL (nobody but the owner).
-- Undo: `docs/runbooks/564-undo.sql`. `471-undo.sql` drops the function whatever
-- its body is, so after it there is nothing of 564 left to undo.
-- **Applied to throwaway databases only.**
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_scrub text;
BEGIN
    SELECT md5(p.prosrc) INTO v_scrub FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_resolution_scrub()');
    IF v_scrub IS DISTINCT FROM '1f23bc543e4a2919f63ddae7f86054d6' THEN
        RAISE EXCEPTION '564: epigraph_resolution_scrub (prosrc md5 %) is not the body this '
                        'file was written from (471''s); re-derive 564 from the live body. '
                        'Nothing was changed', COALESCE(v_scrub, '(absent)')
              USING ERRCODE = '55000';
    END IF;
END $$;

-- 471's body; delta = `labels` in the UPDATE of `claims` (section 1).
CREATE OR REPLACE FUNCTION public.epigraph_resolution_scrub() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_sealed uuid[]; v_all uuid[]; v_mine uuid[]; v_held uuid[];
BEGIN
    SELECT array_agg(n.claim_id) INTO v_sealed FROM sealed n;
    -- A resolver who cannot read the sealed claim takes no lock on it, so one
    -- may be at work on a resolution found here. The record it writes holds the
    -- claims it names: lock what was found, by id, and search again until
    -- nothing is new. Every later statement works on rows locked here.
    LOOP
        WITH RECURSIVE about(id) AS (
            SELECT unnest(v_sealed)
            UNION
            SELECT r.resolution_claim_id
              FROM about a JOIN public.claim_resolutions r
                ON a.id = r.settled_claim_id
                OR (NOT r.own_home AND a.id IN (r.claim_lo, r.claim_hi, r.winner_id)))
        SELECT array_agg(a.id),
               array_agg(a.id) FILTER (WHERE NOT EXISTS (
                   SELECT 1 FROM public.claim_encryption e WHERE e.claim_id = a.id))
          INTO v_all, v_mine FROM about a;
        EXIT WHEN v_all IS NULL OR v_all <@ v_held;
        PERFORM 1 FROM public.claims c WHERE c.id = ANY (v_all) ORDER BY c.id FOR UPDATE;
        v_held := v_all;
    END LOOP;

    UPDATE public.claim_resolutions r
       SET details = NULL,
           prior_decision = (SELECT jsonb_agg(p.v || '{"resolution_details": null}' ORDER BY p.n)
                               FROM jsonb_array_elements(r.prior_decision)
                                    WITH ORDINALITY p(v, n))
     WHERE r.resolution_claim_id = ANY (v_all)
       AND (r.details IS NOT NULL OR r.prior_decision IS NOT NULL);
    -- A resolution kept to the other side of a conflict stays, but not what it
    -- copied of an earlier answer on a claim that goes.
    UPDATE public.claim_resolutions r
       SET prior_decision = (
               SELECT jsonb_agg(CASE WHEN (p.v ->> 'claim_id')::uuid = ANY (v_all)
                                     THEN p.v || '{"resolution_details": null}' ELSE p.v END
                                ORDER BY p.n)
                 FROM jsonb_array_elements(r.prior_decision) WITH ORDINALITY p(v, n))
     WHERE r.own_home AND r.prior_decision IS NOT NULL
       AND (r.claim_lo = ANY (v_all) OR r.claim_hi = ANY (v_all))
       AND NOT r.resolution_claim_id = ANY (v_all);
    UPDATE public.challenges ch SET resolution_details = NULL
     WHERE ch.claim_id = ANY (v_all) AND ch.resolution_details IS NOT NULL;
    UPDATE public.learning_events l SET resolution = '[sealed]', lesson = '[sealed]',
                                        extraction_adjustments = NULL
     WHERE l.conflict_claim_a = ANY (v_all) OR l.conflict_claim_b = ANY (v_all)
        OR l.challenge_id IN (SELECT ch.id FROM public.challenges ch
                               WHERE ch.claim_id = ANY (v_all));
    IF v_mine IS NULL THEN
        RETURN NULL;
    END IF;

    UPDATE public.claims c
       SET content = '[sealed:x' || replace(c.id::text, '-', '') || ']',
           content_hash = sha256(convert_to('[sealed:x' || replace(c.id::text, '-', '') || ']',
                                            'UTF8')),
           signature = NULL, signer_id = NULL, embedding = NULL, embedding_3072 = NULL,
           labels = '{resolution,telemetry}', properties = '{}'
     WHERE c.id = ANY (v_mine);
    -- After the claim rows are locked: whoever writes a vector holds its claim,
    -- so one under way has committed by now and is seen here.
    DELETE FROM public.claim_embeddings v WHERE v.claim_id = ANY (v_mine);
    UPDATE public.claim_versions v
       SET content = '[sealed:x' || replace(v.claim_id::text, '-', '') || ']'
     WHERE v.claim_id = ANY (v_mine);
    UPDATE public.evidence e
       SET raw_content = '[sealed]',
           content_hash = sha256(convert_to('[sealed:x' || replace(e.id::text, '-', '') || ']',
                                            'UTF8')),
           signature = NULL, signer_id = NULL, embedding = NULL, embedding_3072 = NULL,
           properties = '{}', source_url = NULL
     WHERE e.claim_id = ANY (v_mine);
    -- After the evidence rows are locked: whoever writes an evidence vector holds
    -- its evidence row and not the claim.
    DELETE FROM public.evidence_embeddings v USING public.evidence e
     WHERE e.id = v.evidence_id AND e.claim_id = ANY (v_mine);
    UPDATE public.reasoning_traces t
       SET explanation = '[sealed]', labels = '{}', properties = '{}'
     WHERE t.claim_id = ANY (v_mine);
    -- The row is what says a challenge is open, and a seal decides nothing.
    UPDATE public.challenges ch SET explanation = '[sealed]'
     WHERE ch.claim_id = ANY (v_mine) AND NOT ch.writer_owned;
    INSERT INTO public.security_events (event_type, agent_id, success, details)
    VALUES ('challenges.resolution_sealed', NULL, true,
            jsonb_build_object('resolution_claim_ids', v_mine, 'migration', 471));
    RETURN NULL;
END $$;
