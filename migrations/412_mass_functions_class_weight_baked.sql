-- Migration 412: mark the BBAs whose stored masses already carry an
-- evidence-class weight, so the fold never applies a class weight to them a
-- second time (backlog 71d09b8d, evidence-class weights at the fold,
-- shadow-first).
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
-- before, because every clause below requires `evidence_type IS NULL` and the
-- flagged arm IS the untyped chain. No served value moves at deploy by
-- construction. The flag's effect is that a later typing of such a row (a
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
--       * an UNTYPED row on an `assessment` slot (migration 267): only the
--         assess route writes that slot, and before this release it never
--         typed its row;
--       * an UNTYPED agent-less, slot-less, perspective-less `discount` row:
--         assess's input row before it had a slot. An anonymous
--         `/frames/:id/evidence` input has the same shape and cannot be told
--         apart; it is untyped, so flagging it changes no value;
--       * an UNTYPED agent-less, slot-less, perspective-less UNLABELLED row
--         on an assess auto-frame (`research_validity`, `paper_validity_*`):
--         the lone-input fold that replaced assess's input in the shared slot.
--     These are the cohorts `epigraph-cli`'s evidence-type backfill refuses
--     to type as "masses already weighted" (from this release it also
--     refuses every untyped `assessment`-slot row and every flagged row).
--
-- The UPDATE fires 386's statement trigger, which queues each flagged row's
-- claim for a belief recompute; the recompute rewrites the same values.
--
-- NOT FLAGGED, on purpose:
--   * a TYPED `assessment`-slot row. The old route never typed its row, but
--     a run of the evidence-type backfill could: before this release its
--     `decide` refused only agent-less, perspective-less, slot-less rows, so
--     an assess row written agent-owned (before migration 267 moved it onto
--     the slot) on a claim that declares its type was typed from that
--     declaration, `source_strength` left NULL. Such a row reads w x m' today
--     (m' already carries w). Flagging it would move it to the unknown-type
--     weight x m' at deploy, so it is left exactly as it is (weighted twice,
--     moved by lenses) until the later ruling below decides it.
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
-- (4) The typed `assessment`-slot cohort (section 2, NOT FLAGGED) is in the
--     same position as (2) with a type already recorded: a ruling may divide
--     the weight out and keep the type (no flag), or flag it (its value then
--     drops to the unknown-type weight x m'). Count it first:
--       SELECT evidence_type, count(*) FROM public.mass_functions
--        WHERE slot_kind = 'assessment' AND evidence_type IS NOT NULL
--          AND source_strength IS NULL
--        GROUP BY 1;
--     (The old route stored `source_strength` NULL and the backfill leaves
--     it NULL; the new route stores the class's served weight there, so the
--     filter isolates the old rows before and after the binary switch.)
--
-- Measure first (the deployed count of the rows this flags, by cohort; the
-- count also sizes the lock below):
--   SELECT CASE WHEN slot_kind = 'assessment' THEN 'assessment_slot'
--               WHEN combination_method = 'discount' THEN 'legacy_discount'
--               ELSE 'assess_frame_lone' END AS cohort,
--          count(*)
--     FROM public.mass_functions mf
--    WHERE <the predicate below>
--    GROUP BY 1;
-- Informational: every counted row is untyped, so none changes value.
--
-- Lock: ADD COLUMN takes ACCESS EXCLUSIVE on `mass_functions` and holds it
-- to commit, so the UPDATE below and the recompute queueing 386's trigger
-- does for each flagged claim run under it: every BBA read and write waits
-- until 412 commits. `lock_timeout` only bounds acquiring the lock. The
-- count above sizes the window.
--
-- Deploy window: between this migration and the binary switch, the old
-- binary's assess route still writes baked masses, untyped, unflagged,
-- `source_strength` NULL. Such a row reads as before (it is untyped), but it
-- lacks the flag. After the switch, flag it with:
--   UPDATE public.mass_functions SET class_weight_baked = true
--    WHERE slot_kind = 'assessment' AND evidence_type IS NULL
--      AND source_strength IS NULL AND NOT class_weight_baked;
-- Do not run the evidence-type backfill from an older CLI in that window
-- (it would type such a row from its claim's declaration); this release's
-- backfill leaves every untyped `assessment`-slot row untyped. Never re-run
-- this file's full predicate after the switch: the new route writes an
-- UNTYPED assessment row with raw masses when the caller sends a blank
-- evidence type (`source_strength` set), and the flag would mark it as
-- baked, so a later re-derivation (plan step 2) would divide a weight out
-- of masses that never carried it.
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
        (mf.evidence_type IS NULL
         AND mf.slot_kind = 'assessment')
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
