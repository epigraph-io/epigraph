-- 547: a plan's revert can order itself against the acts of a claim's owner, and
-- ends when it meets a sealed claim.
--
-- ===================================================================
-- 1. THE ORDER OF THE ACTS ON A CLAIM
-- ===================================================================
--
-- A revert puts a claim back only when the plan's own move is the newest
-- decision about it. The other decisions are the audit events of publish, share
-- and take back (`security_events`), whose `created_at` is the start of their
-- transaction (396 requires it) and so says nothing about which of two
-- overlapping transactions decided first.
--
-- `security_events_visibility_act_order` writes `audit_order` into the details
-- of those three events: the next value of `privatization_audit_id_seq`, the
-- sequence that numbers a plan's own records. Both are drawn while the
-- transaction holds the row locks of the claims it moved, so of two decisions
-- about one claim the later one has the larger number, whenever they started.
-- `PrivatizationRepository::classify_reverts_conn` compares the numbers; an
-- event written before this file has none and is compared by time, as before.
--
-- ===================================================================
-- 2. THE REFUSAL OF A SEALED CLAIM CARRIES A CODE
-- ===================================================================
--
-- `epigraph_claims_block_widening` (238) refuses to make a sealed claim public.
-- Its text now opens with `PRV02: ` (42501, as before), which the binaries
-- answer as a refusal about the claim's state. A plan's job that meets it ends
-- the plan as `failed`, with the reason, and the plan can be reverted again once
-- the claim is unsealed. What is refused, and when, is 238's.
--
-- ===================================================================
-- 3. DEPLOY AND UNDO
-- ===================================================================
--
-- After 396 and 238. No order against the binaries: an older one ignores the
-- number and does not know the code; a newer one on an older database compares
-- by time. No row is changed. CREATE TRIGGER takes SHARE ROW EXCLUSIVE on
-- `security_events` until the commit. PRECONDITION: the live
-- `epigraph_claims_block_widening` is 238's, else 55000 and nothing is changed.
--
-- Undo: `docs/runbooks/547-undo.sql`, before `238-undo.sql`.

SET LOCAL lock_timeout = '3s';

DO $$
DECLARE v_got text;
BEGIN
    SELECT md5(p.prosrc) INTO v_got FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_claims_block_widening()');
    IF v_got IS NULL OR NOT (v_got = ANY (ARRAY['48728cf66ad07a7cae2d96a5f0577f5d'])) THEN
        RAISE EXCEPTION '547: epigraph_claims_block_widening (prosrc md5 %) is not '
                        '238''s body: a re-statement was applied in between. Re-base 547 on it; '
                        'nothing was changed', COALESCE(v_got, '(absent)')
              USING ERRCODE = '55000';
    END IF;
END $$;

CREATE OR REPLACE FUNCTION public.epigraph_claims_block_widening() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    -- (a) THE SEALED GUARD, UNCONDITIONAL AND WITH NO GUC OVERRIDE (sec F11).
    --     Seal-then-declassify would otherwise yield a PUBLIC row whose content
    --     is a '[sealed:uuid]' stub, embedding NULL, and ciphertext no reader is
    --     entitled to -- permanently unreadable, and with content_hash no longer
    --     agreeing with content. `epigraph.allow_declassify` does NOT reach this
    --     arm, by design: the admin declassification surface sets that GUC.
    --     238: read with definer rights, so a caller outside the ciphertext's
    --     group cannot pass it by not seeing the row.
    IF NEW.visibility = 'public'
       AND EXISTS (SELECT 1 FROM public.claim_encryption ce WHERE ce.claim_id = NEW.id) THEN
        RAISE EXCEPTION 'PRV02: epigraph tenancy: claim % is SEALED and cannot be made '
                        'public. Unseal first, then declassify.', NEW.id
            USING ERRCODE = '42501';
    END IF;
    -- 547: the text opens with its code (state refusal), so a job that meets it
    -- ends instead of trying the same rows again.
    -- (b) Ordinary declassification guard.
    IF OLD.visibility = 'group' AND NEW.visibility = 'public'
       AND COALESCE(pg_catalog.current_setting('epigraph.allow_declassify', true), '') <> 'yes' THEN
        RAISE EXCEPTION 'epigraph tenancy: refusing to declassify claim % from group to '
                        'public. Use the admin declassification surface.', OLD.id
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END $$;

CREATE FUNCTION public.epigraph_visibility_act_order() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    NEW.details := COALESCE(NEW.details, '{}'::jsonb)
        || pg_catalog.jsonb_build_object(
               'audit_order', pg_catalog.nextval('public.privatization_audit_id_seq'::regclass));
    RETURN NEW;
END $$;
COMMENT ON FUNCTION public.epigraph_visibility_act_order() IS
    'Migration 547: numbers the audit event of a publish, share or take back from the sequence '
    'of privatization_audit, so a plan''s revert knows which decision about a claim came last.';

REVOKE EXECUTE ON FUNCTION public.epigraph_claims_block_widening() FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.epigraph_visibility_act_order() FROM PUBLIC;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_claims_block_widening() '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_visibility_act_order() '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the functions of 547 stay '
                     'owned by the migration runner.';
    END IF;
END $$;

CREATE TRIGGER security_events_visibility_act_order
    BEFORE INSERT ON public.security_events
    FOR EACH ROW
    WHEN (NEW.event_type IN ('claim.publicized', 'claim.shared_with_team', 'claim.narrowed'))
    EXECUTE FUNCTION public.epigraph_visibility_act_order();
