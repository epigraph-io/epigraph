-- Migration 412: mark the BBAs whose stored masses already carry an
-- evidence-class weight, so the fold never applies a class weight to them a
-- second time (backlog 71d09b8d, the AD-2 evidence-class slice, shadow-first).
--
-- ===================================================================
-- 1. WHY
-- ===================================================================
--
-- The fold discounts every input BBA by its effective reliability
-- (`epigraph_engine::edge_factor::effective_source_strength_profiled`). For a
-- TYPED row that reliability is the evidence-class weight, resolved through
-- the lens tiers: a perspective's `source_reliability`, a frame's
-- `evidence_type_weights`, the served profile's `[evidence_type_weights]`. So
-- a class weight is a fold-time parameter that a calibration or a lens can
-- change without rewriting any row, PROVIDED the stored masses do not carry
-- it as well.
--
-- `POST /claims/:id/assess` built its masses with the class weight multiplied
-- in (`epigraph_engine::bba::build_bba_directed`) and stored the row untyped,
-- so no lens could move it. From this release the builder stores raw masses
-- and the route records the evidence class on the row, so the fold applies
-- the weight. The rows written before cannot be told apart from raw ones by
-- their masses, so they are FLAGGED here, and the fold reads a flagged row
-- through its untyped chain (stored `source_strength`, else the unknown-type
-- weight) whatever its `evidence_type`: it never re-weights it.
--
-- Shadow-first (no cohort rewrite): every row this flags is read exactly as
-- before, because each one is untyped today and the flagged arm IS the
-- untyped chain. The flag's effect is that a later typing of such a row (a
-- backfill, an operator) cannot make the fold weight it twice.
--
-- ===================================================================
-- 2. WHAT
-- ===================================================================
--
-- (a) `mass_functions.class_weight_baked boolean NOT NULL DEFAULT false`. A
--     constant default, so the ADD COLUMN is catalog-only (no table rewrite).
--     Every writer stores raw class-wise masses from this release, so every
--     new row is unflagged, and the repo's upsert clears the flag when it
--     rewrites a flagged row's masses.
-- (b) Flags the rows the assess route wrote, and the rows of the same stored
--     shape:
--       * every row on an `assessment` slot (migration 267): only the assess
--         route writes that slot;
--       * an UNTYPED agent-less, slot-less, perspective-less `discount` row:
--         assess's input row before it had a slot. An anonymous
--         `/frames/:id/evidence` input has the same shape and cannot be told
--         apart; it is untyped, so flagging it changes no value;
--       * an UNTYPED agent-less, slot-less, perspective-less UNLABELLED row
--         on an assess auto-frame (`research_validity`, `paper_validity_*`):
--         the lone-input fold that replaced assess's input in the shared slot.
--     These are the cohorts `epigraph-cli`'s evidence-type backfill already
--     refuses to type as "masses already weighted".
--
-- The UPDATE fires 386's statement trigger, which queues each flagged row's
-- claim for a belief recompute; the recompute rewrites the same values.
--
-- NOT FLAGGED, on purpose:
--   * `ds_auto` rows (submit_claim, update_with_evidence, workflow outcomes,
--     backfill_factors) written by a release before the single-discount fix
--     hold m = c x w, typed, `source_strength = w`, and the fold reads
--     c x w^2. The schema cannot tell them from the raw rows written since
--     (m = c, same columns), and a deploy-time cutoff is a fact of the
--     deployed database, not of this ledger. Flagging them later is a
--     separate, ruled step; the flagged arm reads their stored
--     `source_strength` (= w), so it would move each from c x w^2 to c x w.
--   * Edge-factor rows: their masses carry the transmission factor, not a
--     class weight.
--
-- ===================================================================
-- 3. COHORT RECOMPUTE PLAN (recorded here; nothing below runs in 412)
-- ===================================================================
--
-- (1) Now: no row is rewritten. A flagged row reads as before; the queued
--     recompute (above) rewrites each flagged claim's cache to the same value.
-- (2) A later ruling may re-derive the flagged assess rows: divide the class
--     weight back out of the supporting mass (exact while the builder's 0.95
--     cap did not bind; the weight's share of the mass went to theta, so the
--     row's theta gives it back), record the type, clear the flag, recompute
--     the claim. Until then they stay frozen against every lens.
-- (3) The `ds_auto` cohort written before the single-discount fix (section 2)
--     needs the deployed cutoff (the deploy time of that fix) to be told
--     apart; measure it before ruling on it.
--
-- Measure first (the deployed count the ruling asks for, by cohort and type):
--   SELECT CASE WHEN slot_kind = 'assessment' THEN 'assessment_slot'
--               WHEN combination_method = 'discount' THEN 'legacy_discount'
--               ELSE 'assess_frame_lone' END AS cohort,
--          evidence_type IS NOT NULL AS typed, count(*)
--     FROM public.mass_functions mf
--    WHERE <the predicate below>
--    GROUP BY 1, 2;
-- A typed row in the `assessment_slot` cohort is the only row whose value
-- this changes (from the class weight, applied a second time, to the
-- untyped chain); expect none.
--
-- Deploy window: between this migration and the binary switch, the old
-- binary's assess route still writes baked masses, untyped, unflagged. Such
-- a row reads as before (it is untyped), but it lacks the flag. After the
-- switch, flag it with:
--   UPDATE public.mass_functions SET class_weight_baked = true
--    WHERE slot_kind = 'assessment' AND evidence_type IS NULL
--      AND NOT class_weight_baked;
-- Never re-run this file's full predicate after the switch: its
-- assessment-slot clause has no type filter, so it would flag the raw typed
-- rows the new binary writes.
--
-- Undo: `docs/runbooks/412-undo.sql`.

SET LOCAL lock_timeout = '3s';

ALTER TABLE public.mass_functions
    ADD COLUMN IF NOT EXISTS class_weight_baked boolean NOT NULL DEFAULT false;

COMMENT ON COLUMN public.mass_functions.class_weight_baked IS
    'Migration 412 (backlog 71d09b8d): true when the stored masses already carry an '
    'evidence-class weight (the assess route before 412). The fold then reads the row '
    'through its untyped chain (stored source_strength, else the unknown-type weight) '
    'and never applies a class weight to it. Set only by migration 412; a writer that '
    'rewrites the masses clears it.';

UPDATE public.mass_functions mf
   SET class_weight_baked = true
 WHERE NOT mf.class_weight_baked
   AND (
        mf.slot_kind = 'assessment'
     OR (mf.evidence_type IS NULL
         AND mf.source_agent_id IS NULL
         AND mf.perspective_id IS NULL
         AND mf.slot_id IS NULL
         AND mf.combination_method = 'discount')
     OR (mf.evidence_type IS NULL
         AND mf.source_agent_id IS NULL
         AND mf.perspective_id IS NULL
         AND mf.slot_id IS NULL
         AND mf.combination_method IS NULL
         AND EXISTS (SELECT 1 FROM public.frames f
                      WHERE f.id = mf.frame_id
                        AND (f.name = 'research_validity'
                             OR f.name LIKE 'paper\_validity\_%')))
   );
