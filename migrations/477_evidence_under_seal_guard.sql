-- 477: a sealed claim's own group holds no new plaintext evidence on it.
--
-- ===================================================================
-- 0. WHY THIS FILE EXISTS
-- ===================================================================
--
-- A seal replaces a claim's content, its versions and the evidence its owner
-- group holds with ciphertext. The seal-commit covers every evidence row that
-- exists when it takes its locks. This file holds the same rule for the rows and
-- the owners that change afterwards: while a claim is sealed, its own group holds
-- no new plaintext evidence on it.
--
-- ===================================================================
-- 1. WHAT THIS FILE DOES
-- ===================================================================
--
--   1. `epigraph_evidence_under_seal_guard()`: refuses `EVS01: ` as 42501 when
--      the row's claim carries ciphertext and the row's owner group is the
--      claim's owner group.
--      A row that carries its own ciphertext record is admitted.
--   2. `evidence_under_seal_guard`, AFTER INSERT OR UPDATE OF claim_id,
--      owner_group_id FOR EACH ROW on `evidence`.
--   3. `epigraph_sealed_claim_owner_guard()`: refuses `EVS02: ` as 42501 when a
--      claim that carries ciphertext changes owner to a group that holds a
--      plaintext evidence row on it.
--   4. `sealed_claim_owner_guard`, AFTER UPDATE OF owner_group_id FOR EACH ROW on
--      `claims`, fired only when the owner changed.
--
-- So when a statement ends, it has put no plaintext evidence row and no sealed
-- claim into the same group.
--
-- WHY THE CLAIM HAS A GUARD OF ITS OWN. A group can hold a plaintext row on
-- another group's sealed claim: the seal leaves it, and (1) admits it. When the
-- claim then moves to that group no evidence row changes, so (2) does not fire,
-- and the row is plaintext in the sealed claim's own group. The move is refused
-- as (2) refuses a move that carries a plaintext row: unseal, move, seal again.
--
-- WHY `owner_group_id` IS IN THE LIST. The owner a statement names is not always
-- the one the row ends with. `evidence_inherit_tenancy` (an AFTER STATEMENT
-- trigger, 070's, last re-stated by 168) gives an inserted row its claim's
-- owner by a second UPDATE, after this trigger has judged the INSERT. That
-- UPDATE names `owner_group_id`, so the row is judged again as it settles.
--
-- WHY A CIPHERTEXT ROW IS ADMITTED. Moving a sealed claim to another group
-- (`epigraph_propagate_tenancy`) updates the owner of its evidence. The rows the
-- seal encrypted go with it. A plaintext row the move would carry into the
-- claim's group refuses the whole move.
--
-- OTHER WRITES THAT CAN BRING A ROW INTO THE CLAIM'S GROUP, AND WHAT COVERS THEM:
--
--   * Un-hiding a pinned row (the operator `hide` in reverse) deletes the pin
--     and then updates the owner: judged on that UPDATE. Deleting the pin alone
--     moves nothing; the re-sync that later follows it is an owner UPDATE.
--   * `writer_owned` cleared on its own leaves the owner as it is. The
--     propagation that clears it on a narrowing sets the owner in the same
--     UPDATE, and any later re-sync is an owner UPDATE.
--   * `raw_content` is not in the list, because the unseal writes the plaintext
--     back while the row still has its ciphertext record. An edit of a sealed
--     row's body is refused by `EvidenceRepository::update_raw_content`, which
--     does not match a row that holds the seal's sentinel.
--
-- The refusal has no exemption for a privileged session: a maintenance INSERT
-- leaves the same plaintext row. Unseal, add the evidence, then seal again.
--
-- WHY A DEFINER BODY. The writer need not be able to read `claim_encryption`
-- (its row security is keyed on the ciphertext's group), so an invoker body
-- could pass by not seeing the row; `evidence_encryption` is the same, and so is
-- `evidence` for the claim's guard. Owned by `epigraph_maintenance`, the form
-- 212 and 238 use on the same table. A trigger function cannot be called
-- directly and firing it needs no EXECUTE, so it answers nobody's question
-- about an id they cannot already attach evidence to.
--
-- WHY IT LOCKS THE CLAIM FIRST. The seal-commit holds the claim `FOR UPDATE`.
-- `FOR KEY SHARE` waits for it, and the ciphertext lookup is a LATER statement
-- of a VOLATILE body, so it reads what the seal committed. The other order is
-- the commit's: its `FOR UPDATE` waits for this row's transaction, and its own
-- later read then sees the row. The foreign key takes the same lock on the same
-- row for an INSERT and for a new `claim_id`. An owner UPDATE takes it anew,
-- after the evidence row's own lock: the propagation already holds the claim,
-- and a writer that does not can meet a seal of the same claim in a deadlock,
-- which PostgreSQL ends by failing one of the two.
--
-- WHY A SEALED CLAIM IS THEN LOCKED `FOR SHARE`. An owner change of the claim
-- does not wait for `FOR KEY SHARE`, so a row arriving in the claim's NEXT group
-- and the claim moving there could each miss the other. `FOR SHARE` waits for
-- the move and makes the move wait: whichever is second sees the first. Only a
-- claim that carries ciphertext is locked this way, so evidence on every other
-- claim is written as before.
--
-- ===================================================================
-- 2. WHAT IT DOES NOT CHANGE
-- ===================================================================
--
-- * Evidence ANOTHER group holds on a sealed claim. The seal leaves those rows
--   alone, so a new one that stays in that group is admitted as before.
-- * A sealed claim that changes group: it still moves, with its encrypted
--   evidence, to any group that holds no plaintext row on it.
-- * Seal and unseal themselves, which UPDATE other columns, and every UPDATE
--   that names neither `claim_id` nor `owner_group_id`.
-- * Existing rows. Nothing is scanned or rewritten.
--
-- ===================================================================
-- 3. DEPLOY
-- ===================================================================
--
-- Either order with the binaries. `CREATE TRIGGER` on `claims` and on `evidence`
-- waits for the writers in progress and blocks new ones until the commit; the
-- lock_timeout below fails the migration instead of queueing. Undo: `docs/runbooks/477-undo.sql`.

SET LOCAL lock_timeout = '3s';

-- New functions and triggers, with no predecessor: plain CREATE, so a name
-- already taken fails the migration instead of being replaced.
CREATE FUNCTION public.epigraph_evidence_under_seal_guard()
RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_owner uuid;
BEGIN
    PERFORM 1 FROM public.claims c WHERE c.id = NEW.claim_id FOR KEY SHARE;
    -- A separate statement on purpose: it must see a seal that committed while
    -- the one above waited.
    IF NOT EXISTS (SELECT 1 FROM public.claim_encryption ce WHERE ce.claim_id = NEW.claim_id)
       OR EXISTS (SELECT 1 FROM public.evidence_encryption ee WHERE ee.evidence_id = NEW.id) THEN
        RETURN NULL;
    END IF;
    SELECT c.owner_group_id INTO v_owner
      FROM public.claims c WHERE c.id = NEW.claim_id
       FOR SHARE;
    IF v_owner = NEW.owner_group_id THEN
        RAISE EXCEPTION 'EVS01: the claim is sealed; its group adds evidence to it after an unseal'
              USING ERRCODE = '42501';
    END IF;
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION public.epigraph_evidence_under_seal_guard() FROM PUBLIC;
COMMENT ON FUNCTION public.epigraph_evidence_under_seal_guard() IS
    'Migration 477: refuses (EVS01, 42501) a plaintext evidence row of the claim''s own group '
    'under a sealed claim, after waiting for a seal in progress.';

-- The claim row is held by the statement that fired this, so a writer the guard
-- above holds at `FOR SHARE` has committed, or waits and sees the new owner.
CREATE FUNCTION public.epigraph_sealed_claim_owner_guard()
RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.claim_encryption ce WHERE ce.claim_id = NEW.id)
       AND EXISTS (SELECT 1 FROM public.evidence e
                    WHERE e.claim_id = NEW.id
                      AND e.owner_group_id = NEW.owner_group_id
                      AND NOT EXISTS (SELECT 1 FROM public.evidence_encryption ee
                                       WHERE ee.evidence_id = e.id)) THEN
        RAISE EXCEPTION 'EVS02: the claim is sealed and the group it would move to holds evidence '
                        'on it that is not; unseal the claim, move it, and seal it again'
              USING ERRCODE = '42501';
    END IF;
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION public.epigraph_sealed_claim_owner_guard() FROM PUBLIC;
COMMENT ON FUNCTION public.epigraph_sealed_claim_owner_guard() IS
    'Migration 477: refuses (EVS02, 42501) an owner change of a sealed claim to a group that '
    'holds a plaintext evidence row on it.';

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_evidence_under_seal_guard() '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_sealed_claim_owner_guard() '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 477 trigger '
                     'bodies stay owned by the migration runner.';
    END IF;
END $$;

CREATE TRIGGER evidence_under_seal_guard
    AFTER INSERT OR UPDATE OF claim_id, owner_group_id ON public.evidence
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_evidence_under_seal_guard();

CREATE TRIGGER sealed_claim_owner_guard
    AFTER UPDATE OF owner_group_id ON public.claims
    FOR EACH ROW WHEN (OLD.owner_group_id IS DISTINCT FROM NEW.owner_group_id)
    EXECUTE FUNCTION public.epigraph_sealed_claim_owner_guard();
