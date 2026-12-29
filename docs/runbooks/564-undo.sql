-- Undo migration 564 (blanked_resolution_labels, wave F1): restore 471's
-- `epigraph_resolution_scrub()` byte for byte.
--
-- ORDER: BEFORE docs/runbooks/471-undo.sql, which drops the function. After that
-- one there is nothing left to undo here, and this refuses.
--
-- WHAT IT LEAVES: every row. The labels a seal blanked while 564 stood do not
-- come back; nothing holds them. 564's `_sqlx_migrations` row stays
-- (re-introducing the rule is a NEW migration).
--
-- Run on the migration (superuser) DSN. One transaction, idempotent. CREATE OR
-- REPLACE keeps the owner and the ACL. No binary needs rolling back.
--
-- PRECONDITION: the live body is 564's (or already the restored one), else this
-- refuses 55000 and changes nothing: a later migration re-stated the function,
-- and it is undone first.
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_scrub text;
BEGIN
    SELECT md5(p.prosrc) INTO v_scrub FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_resolution_scrub()');
    IF v_scrub IS NULL
       OR v_scrub NOT IN ('6626a310553116311191d15d80954910', '1f23bc543e4a2919f63ddae7f86054d6') THEN
        RAISE EXCEPTION '564-undo: epigraph_resolution_scrub (prosrc md5 %) is neither 564''s '
                        'body nor the one 564 replaced: 471 was undone already, or a later '
                        'migration re-stated it and is undone first. Nothing was changed',
                        COALESCE(v_scrub, '(absent)')
              USING ERRCODE = '55000';
    END IF;
END $$;

-- 471's body.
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
           properties = '{}'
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
COMMIT;
