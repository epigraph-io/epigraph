-- ===================================================================
-- 461-undo.sql: take migration 461 (`claim_resolutions` and its functions and
-- triggers; backlog 915dc064) back out, in ONE transaction, on the migration
-- (superuser) DSN.
--
-- ORDER: the binary FIRST. A binary built with 461 calls
-- `epigraph_resolution_begin` and reads `claim_resolutions`; without them it
-- cannot settle a challenge or list challenges. Roll it back, then run this.
--
-- EXPORT FIRST. This DROPS the record of what each resolution claim settled,
-- which nothing else holds:
--   \copy (SELECT * FROM public.claim_resolutions) TO 'claim_resolutions.csv' CSV HEADER
-- Its `prior_decision` column is also the only copy of what a challenge row
-- said before a resolution claim answered it.
--
-- WHAT IT PUTS BACK: `epigraph_resolve_challenge` with 168's body (its search
-- path stays `pg_catalog, pg_temp`), and on each
-- losing side's challenge of a conflict the winner's id, which an older binary
-- reads there. Only where every reader of the challenge can read the winner;
-- elsewhere the older binary shows the conflict as settled without a winner.
--
-- WHAT IT LEAVES: the resolution claims (ordinary claims labelled `resolution`),
-- the challenges filed on them, each settled challenge's state, the
-- `security_events` rows, and 461's `_sqlx_migrations` row. From then on a
-- resolution claim NO LONGER FOLLOWS the claims it is about: a claim that is
-- narrowed later leaves its resolutions where they are, and one that is sealed
-- later leaves their words readable. Idempotent.
-- Re-introducing the table is a NEW migration.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';
DO $undo$ BEGIN
    IF to_regclass('public.claim_resolutions') IS NOT NULL THEN
        UPDATE public.challenges ch
           SET resolution_details = COALESCE(ch.resolution_details, '{}'::jsonb)
               || jsonb_build_object('winner_id', w.id::text)
          FROM public.claim_resolutions r, public.claims w
         WHERE r.subject_kind = 'conflict' AND ch.state = 'accepted'
           AND (r.decided_challenge_id = ch.id OR r.taken_over_ids @> ARRAY[ch.id])
           AND w.id = CASE WHEN ch.claim_id = r.claim_lo THEN r.claim_hi ELSE r.claim_lo END
           AND (w.visibility = 'public'
                OR (ch.visibility = w.visibility AND ch.owner_group_id = w.owner_group_id));
    END IF;
END $undo$;
DROP TRIGGER IF EXISTS challenges_resolution_withdrawn ON public.challenges;
DROP TRIGGER IF EXISTS claim_encryption_scrubs_resolutions ON public.claim_encryption;
DROP TRIGGER IF EXISTS claims_resolutions_follow ON public.claims;
DROP TRIGGER IF EXISTS claims_resolution_width_guard ON public.claims;
DROP TRIGGER IF EXISTS claims_resolution_not_retired ON public.claims;
CREATE OR REPLACE FUNCTION public.epigraph_resolve_challenge(
    p_challenge uuid, p_state text, p_details jsonb)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_principal uuid := public.epigraph_principal_id();
        v_claim uuid; v_claim_owner uuid; v_claim_vis character varying(16);
        v_row_owner uuid; v_writer_owned boolean; v_before character varying(20);
BEGIN
    IF v_principal IS NULL THEN
        RAISE EXCEPTION 'CR01: setting a challenge''s resolution status needs a session '
            'principal (epigraph.principal_id) to name as the resolver; nothing was written'
            USING ERRCODE = '42501';
    END IF;
    IF public.epigraph_is_elevated() THEN
        RAISE EXCEPTION 'CR05: an elevated session writes no challenge; nothing was written'
            USING ERRCODE = '42501';
    END IF;
    -- The CLAIM first, and only if this session can read it: the readability
    -- predicate is in the WHERE, so a caller that cannot read the claim locks
    -- nothing and never waits on a hidden row (a wait would tell a hidden id
    -- from a random one). FOR SHARE holds the claim's tenancy (owner,
    -- visibility) still until the write commits, so the CR03 check and the
    -- UPDATE see the same claim; claim before challenge is the order arm (d)'s
    -- propagation takes (the claims row, then its challenges).
    SELECT c.id, c.owner_group_id, c.visibility
      INTO v_claim, v_claim_owner, v_claim_vis
      FROM public.claims c
     WHERE c.id = (SELECT ch.claim_id FROM public.challenges ch WHERE ch.id = p_challenge)
       AND (c.visibility = 'public' OR c.owner_group_id = ANY (public.epigraph_session_groups()))
       FOR SHARE OF c;
    IF FOUND THEN
        SELECT ch.owner_group_id, ch.writer_owned, ch.state
          INTO v_row_owner, v_writer_owned, v_before
          FROM public.challenges ch
         WHERE ch.id = p_challenge AND ch.claim_id = v_claim
           FOR UPDATE OF ch;
    END IF;
    -- Not found and not readable give the SAME answer: no existence oracle.
    IF NOT FOUND THEN
        RAISE EXCEPTION 'CR02: challenge not found' USING ERRCODE = 'P0002';
    END IF;
    IF NOT (v_claim_owner = ANY (public.epigraph_writable_groups())) THEN
        RAISE EXCEPTION 'new row violates row-level security policy for table "challenges"'
            USING ERRCODE = '42501',
                  DETAIL = 'CR03: only a writer of the challenged claim''s owning group sets '
                           'a challenge''s resolution status';
    END IF;
    -- After CR02/CR03, so a non-reader learns nothing of a hidden row's state.
    IF v_before = 'withdrawn' THEN
        RAISE EXCEPTION 'CR06: the challenger withdrew this challenge; a withdrawn challenge '
            'takes no resolution status; nothing was written'
            USING ERRCODE = '55000';
    END IF;
    IF p_state IS NULL OR p_state NOT IN ('under_review', 'accepted', 'rejected') THEN
        RAISE EXCEPTION 'CR04: % is not a resolution status (under_review, accepted, '
            'rejected); nothing was written', COALESCE(p_state, 'NULL')
            USING ERRCODE = '22023';
    END IF;
    UPDATE public.challenges
       SET state = p_state,
           resolved_by = v_principal,
           resolution_details = p_details,
           resolved_at = CASE WHEN p_state IN ('accepted', 'rejected') THEN now()
                              ELSE resolved_at END
     WHERE id = p_challenge;
    INSERT INTO public.security_events (event_type, agent_id, success, details)
    VALUES ('challenges.claim_owner_resolution', v_principal, true,
            jsonb_build_object(
                'challenge_id',             p_challenge,
                'claim_id',                 v_claim,
                'claim_owner_group_id',     v_claim_owner,
                'challenge_owner_group_id', v_row_owner,
                'writer_owned',             v_writer_owned,
                'state_before',             v_before,
                'state_after',              p_state,
                'resolver_agent_id',        v_principal,
                'migration',                168));
END $$;
DROP FUNCTION IF EXISTS public.epigraph_resolution_challenge_withdrawn();
DROP FUNCTION IF EXISTS public.epigraph_claim_resolutions_follow();
DROP FUNCTION IF EXISTS public.epigraph_claim_resolution_width_guard();
DROP FUNCTION IF EXISTS public.epigraph_claim_resolution_not_retired();
DROP FUNCTION IF EXISTS public.epigraph_resolution_record(
    uuid, uuid, uuid, uuid, uuid, text, uuid[], jsonb);
DROP FUNCTION IF EXISTS public.epigraph_resolution_project(text[]);
DROP FUNCTION IF EXISTS public.epigraph_resolution_begin(uuid, uuid, uuid, uuid, text);
DROP FUNCTION IF EXISTS public.epigraph_resolution_scrub();
DROP FUNCTION IF EXISTS public.epigraph_resolution_lock_challenge(uuid);
DROP FUNCTION IF EXISTS public.epigraph_resolution_lock(uuid[]);
DROP FUNCTION IF EXISTS public.epigraph_resolution_lineage(uuid[]);
DROP FUNCTION IF EXISTS public.epigraph_resolution_statuses(uuid[]);
DROP FUNCTION IF EXISTS public.epigraph_resolution_tenancy(uuid);
DROP FUNCTION IF EXISTS public.epigraph_resolution_home(uuid[], uuid);
DROP FUNCTION IF EXISTS public.epigraph_resolution_subject(text);
DROP FUNCTION IF EXISTS public.epigraph_resolution_answer(uuid);
DROP FUNCTION IF EXISTS public.epigraph_resolution_readable(uuid);
DROP TABLE IF EXISTS public.claim_resolutions;
COMMIT;
