-- Undo migration 547 (revert_order_and_sealed_refusal): put 238's
-- `epigraph_claims_block_widening` back, and drop the trigger
-- `security_events_visibility_act_order` with its function.
--
-- READ FIRST: a revert then orders the acts written after this undo by the start
-- of their transactions, and a revert that meets a sealed claim is tried again
-- instead of ending its plan. Revert no plan while acts on its claims may be
-- running. No binary needs rolling back. No row changes: numbers already
-- written stay, and are still compared.
--
-- ORDER: before `238-undo.sql`. No order against `546-undo.sql`, `545-undo.sql`,
-- `544-undo.sql`, `542-undo.sql` or `541-undo.sql`.
--
-- Run on the migration (superuser) DSN, in one transaction. Idempotent. 547's
-- `_sqlx_migrations` row stays; re-introducing the change is a NEW migration.
--
-- PRECONDITION: the bodies are 547's (or already undone), else 55000 and nothing
-- is changed.
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE v_got text;
BEGIN
    SELECT md5(p.prosrc) INTO v_got FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_claims_block_widening()');
    IF v_got IS NULL OR NOT (v_got = ANY (ARRAY['6b0150949f4b204bcd0234b9cc1f6b0a', '48728cf66ad07a7cae2d96a5f0577f5d'])) THEN
        RAISE EXCEPTION '547-undo: epigraph_claims_block_widening (prosrc md5 %) is neither '
                        '547''s body nor 238''s: a later migration re-stated it. Undo that migration first; '
                        'nothing was changed', COALESCE(v_got, '(absent)')
              USING ERRCODE = '55000';
    END IF;
END $$;

DO $$
DECLARE v_got text;
BEGIN
    SELECT md5(p.prosrc) INTO v_got FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_visibility_act_order()');
    IF v_got IS NOT NULL AND v_got <> 'cb3226ec82cb928a46581afb462e14de' THEN
        RAISE EXCEPTION '547-undo: epigraph_visibility_act_order (prosrc md5 %) is not '
                        '547''s body: a later migration re-stated it. Undo that migration first; '
                        'nothing was changed', v_got
              USING ERRCODE = '55000';
    END IF;
END $$;

DROP TRIGGER IF EXISTS security_events_visibility_act_order ON public.security_events;
DROP FUNCTION IF EXISTS public.epigraph_visibility_act_order();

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
        RAISE EXCEPTION 'epigraph tenancy: claim % is SEALED and cannot be made '
                        'public. Unseal first, then declassify.', NEW.id
            USING ERRCODE = '42501';
    END IF;
    -- (b) Ordinary declassification guard.
    IF OLD.visibility = 'group' AND NEW.visibility = 'public'
       AND COALESCE(pg_catalog.current_setting('epigraph.allow_declassify', true), '') <> 'yes' THEN
        RAISE EXCEPTION 'epigraph tenancy: refusing to declassify claim % from group to '
                        'public. Use the admin declassification surface.', OLD.id
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END $$;

COMMIT;
