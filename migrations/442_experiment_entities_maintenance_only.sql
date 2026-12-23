-- 442: `experiment_entities` is maintenance-only (backlog 15fc940e; part of the
-- "every table carries tenancy" umbrella, backlog 75d6dd3c).
--
-- ===================================================================
-- 1. WHY
-- ===================================================================
--
-- `experiment_entities` (001) is the entity registry of the experiment family:
-- a canonical name, a type, aliases, an embedding and a property bag, unique on
-- (lower(canonical_name), entity_type) across the whole instance. It has no
-- claim, no parent and no agent column, so no owner can be derived for a row,
-- and 426 (which gave `experiments` and `experiment_results` tenancy) left it
-- unclassified. It had no row security: any application session could read
-- every name in it, whichever group's claim the name was extracted from.
--
-- Nothing reads or writes it: no statement in the binaries or scripts of this
-- repository names it, and 118 already took every application write. So its
-- class is MAINTENANCE-ONLY: no application reader, no application writer.
--
-- ===================================================================
-- 2. WHAT THIS FILE DOES
-- ===================================================================
--
-- ENABLEs and FORCEs row security with ONE policy,
-- `experiment_entities_bypass_only`, in the shape of 078's
-- `rls_canary_bypass_only`: a maintenance session or a maintenance-owned
-- definer passes, everything else reads no row and writes none. The policy has
-- to exist: the maintenance role is not BYPASSRLS, so FORCE with no policy at
-- all would shut it out too.
--
-- NOT changed:
--   * Grants. The application role keeps SELECT (and reads zero rows); the
--     maintenance role keeps SELECT, INSERT and UPDATE.
--   * `experiment_entity_mentions` and `experiment_triples`, which reference
--     this table and carry their claim's tenancy (062). Their foreign-key
--     checks and this table's ON DELETE CASCADE run with row security off, so
--     a session may still store a mention or a triple naming an entity id it
--     cannot read. Such a write can therefore tell whether a given entity id
--     exists (a random UUID), as it could before; it reveals no name.
--   * `entities` and `entity_merge_candidates`, the other entity registry,
--     whose class is still open.
--   * No tenancy columns are added and no `tenancy_exempt` row: the table is
--     covered by row security, and no row has an owner to record.
--
-- If an application writer ever appears, a new migration reclassifies the
-- table with an owner declared at write.
--
-- ===================================================================
-- 3. DEPLOY AND UNDO
-- ===================================================================
--
-- No row changes, whatever the table holds. ACCESS EXCLUSIVE on
-- `experiment_entities` alone, for an instant; the 3s `lock_timeout` fails the
-- file with nothing changed on a busy table (re-run it).
--
-- Apply BEFORE, or with, the API binary built with it: that binary lists the
-- table in `FORCE_PROTECTED_SET` and refuses to serve where it is not FORCEd.
-- An older binary is unaffected. Undo: `docs/runbooks/442-undo.sql`, after
-- rolling the binary back.

SET LOCAL lock_timeout = '3s';

ALTER TABLE public.experiment_entities ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.experiment_entities FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS experiment_entities_bypass_only ON public.experiment_entities;
CREATE POLICY experiment_entities_bypass_only ON public.experiment_entities
    FOR ALL TO PUBLIC
    USING (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass()))
    WITH CHECK (
        (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass()));
