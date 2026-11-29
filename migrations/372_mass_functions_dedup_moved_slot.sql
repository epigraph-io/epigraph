-- 372: admit a fourth BBA slot kind, `dedup_moved`, so a dedup repair can
-- move a duplicate's LIVE row onto its canonical past a RETRACTED row that
-- holds the row's key there (backlog f592b351).
--
-- ===================================================================
-- 1. WHY
-- ===================================================================
--
-- A dedup repair (`ClaimRepository::repair_marked_duplicate_conn`) pools the
-- duplicate's belief inputs onto the canonical claim. A row whose upsert key
-- `mass_functions_unique_per_key` (claim, frame, source agent, perspective,
-- slot; 034, 267) the canonical already holds is not moved, so the same
-- source is not counted twice. A RETRACTED row holds its key too (184,
-- ruling R-103), and it counts for nothing: when the canonical's only row at
-- the key is retracted, the duplicate's live row stayed on the duplicate and
-- the merged claim folded neither.
--
-- The repair now moves such a row onto the canonical on the slot
-- (`slot_kind = 'dedup_moved'`, `slot_id` = the duplicate's id). That key is
-- the canonical's alone for that duplicate, so it never collides, and the
-- retracted row keeps its own key untouched. An un-mark puts the row back on
-- the duplicate at its original key (the repair's revert record names it).
-- Only a row with NO perspective and NO slot is re-keyed: 267's rule that a
-- BBA carries at most one of a perspective or a slot stands, and a row that
-- already has one stays on the duplicate and is reported
-- (`DedupRepair::live_rows_left_on_duplicate`).
--
-- ===================================================================
-- 2. WHAT IT DOES (one transaction)
-- ===================================================================
--
-- Re-creates 267's `mass_functions_slot_shape` under the same name with
-- `'dedup_moved'` added to the kind list; the other two clauses are 267's
-- verbatim (kind and id together; never a perspective and a slot). Added NOT
-- VALID and then validated, so the scan runs under SHARE UPDATE EXCLUSIVE
-- after the brief ACCESS EXCLUSIVE of the swap. Every existing row satisfies
-- the wider check. The `slot_kind` column comment names the new kind.
--
-- No function, trigger, grant, policy or index changes. No table is added,
-- so no tenancy declaration is needed. Readers treat a `dedup_moved` row as
-- the unslotted row it was (`BbaSlot::from_columns` answers `None` for it).
--
-- Undo: `docs/runbooks/372-undo.sql` (refuses while a `dedup_moved` row
-- exists; un-mark those dedups first).

SET LOCAL lock_timeout = '3s';

ALTER TABLE public.mass_functions
    DROP CONSTRAINT mass_functions_slot_shape,
    ADD CONSTRAINT mass_functions_slot_shape CHECK (
        (slot_kind IS NULL) = (slot_id IS NULL)
        AND (slot_kind IS NULL
             OR slot_kind IN ('edge', 'evidence', 'assessment', 'dedup_moved'))
        AND (slot_kind IS NULL OR perspective_id IS NULL)) NOT VALID;

ALTER TABLE public.mass_functions VALIDATE CONSTRAINT mass_functions_slot_shape;

COMMENT ON COLUMN public.mass_functions.slot_kind IS
    'What keys this BBA besides (claim, frame, source agent) when it is not a '
    'perspective''s: ''edge'' (slot_id = the edge''s id; the edge factor), '
    '''evidence'' (slot_id = the evidence row''s id; the DS evidence auto-wire), '
    '''assessment'' (slot_id = the owner''s derived assessment slot; '
    '/claims/:id/assess) or ''dedup_moved'' (slot_id = the duplicate claim''s '
    'id; a dedup repair moved this unslotted row onto its canonical past a '
    'retracted row holding its key, migration 372). NULL for every other row. '
    'Never set together with perspective_id. Migration 267.';
