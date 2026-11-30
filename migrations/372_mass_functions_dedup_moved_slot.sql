-- 372: admit a fourth BBA slot kind, `dedup_moved`, so a dedup repair can
-- move a duplicate's LIVE row onto its canonical past a RETRACTED row that
-- holds the row's key there (backlog f592b351), and keep a claim to ONE live
-- unslotted view of each source.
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
-- (`DedupRepair::live_rows_left_on_duplicate`). A row already on a
-- `dedup_moved` slot is never moved again by a later repair (it stays on
-- the claim it was moved to, and is reported the same way).
--
-- ===================================================================
-- 2. ONE LIVE UNSLOTTED VIEW PER SOURCE
-- ===================================================================
--
-- Every reader folds a `dedup_moved` row as the unslotted row it was, but
-- `mass_functions_unique_per_key` sees it as another key. Without a second
-- rule a claim could fold two live unslotted views of one source on one
-- frame: a second duplicate re-keyed past the same retracted holder, the
-- source un-retracting that holder after the move, or a later write at the
-- unslotted key once the holder is purged. The partial unique index
-- `mass_functions_one_live_unslotted_per_source` makes that state
-- unrepresentable: per (claim, frame, source agent) at most ONE live row with
-- no perspective whose slot is none or `dedup_moved`. The dedup repair tests
-- the same rule first, so a dedup keeps such a row on the duplicate instead
-- of failing. Any other write that would break it fails 23505 on the index,
-- which the application answers as a refusal of state (HTTP 409) naming the
-- way out (retract one of the two views, or un-mark the dedup). Rows with no
-- source agent are outside the rule; the repair never re-keys one.
--
-- Every existing row satisfies it: with no `dedup_moved` row the indexed set
-- is the live unslotted rows with no perspective, which `unique_per_key`
-- (NULLS NOT DISTINCT) already keeps to one per (claim, frame, agent). It is
-- no writer's `ON CONFLICT` arbiter (their targets name the full key).
--
-- ===================================================================
-- 3. WHAT IT DOES (one transaction)
-- ===================================================================
--
-- * Re-creates 267's `mass_functions_slot_shape` under the same name with
--   `'dedup_moved'` added to the kind list; the other two clauses are 267's
--   verbatim (kind and id together; never a perspective and a slot). Every
--   existing row satisfies the wider check.
-- * Creates the unique index of section 2.
-- * The `slot_kind` column comment names the new kind.
--
-- LOCKS: one transaction, so the ACCESS EXCLUSIVE lock the constraint swap
-- takes on `mass_functions` is held through the check's full-table scan and
-- the index build: every read and write of the table waits for both. Measure
-- `SELECT count(*), pg_size_pretty(pg_total_relation_size('mass_functions'))
-- FROM mass_functions` first and apply in a quiet window.
--
-- No function, trigger, grant or policy changes. No table is added, so no
-- tenancy declaration is needed. Readers treat a `dedup_moved` row as the
-- unslotted row it was (`BbaSlot::from_columns` answers `None` for it).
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
        AND (slot_kind IS NULL OR perspective_id IS NULL));

CREATE UNIQUE INDEX mass_functions_one_live_unslotted_per_source
    ON public.mass_functions (claim_id, frame_id, source_agent_id)
    WHERE retracted_at IS NULL
      AND source_agent_id IS NOT NULL
      AND perspective_id IS NULL
      AND (slot_kind IS NULL OR slot_kind = 'dedup_moved');

COMMENT ON INDEX public.mass_functions_one_live_unslotted_per_source IS
    'At most one LIVE unslotted view of a source per (claim, frame): a row with '
    'no perspective whose slot is none or ''dedup_moved'' (which every reader '
    'folds as unslotted). Migration 372.';

COMMENT ON COLUMN public.mass_functions.slot_kind IS
    'What keys this BBA besides (claim, frame, source agent) when it is not a '
    'perspective''s: ''edge'' (slot_id = the edge''s id; the edge factor), '
    '''evidence'' (slot_id = the evidence row''s id; the DS evidence auto-wire), '
    '''assessment'' (slot_id = the owner''s derived assessment slot; '
    '/claims/:id/assess) or ''dedup_moved'' (slot_id = the duplicate claim''s '
    'id; a dedup repair moved this unslotted row onto its canonical past a '
    'retracted row holding its key, migration 372). NULL for every other row. '
    'Never set together with perspective_id. Migration 267.';
