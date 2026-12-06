-- 402_validate_claim_retraction_record.sql -- VALIDATE the two CHECKs 398
-- added `NOT VALID` on `claims`.
--
-- 398 adds `claims_retired_kind_known` and `claims_retraction_record_shape`
-- `NOT VALID` so that it does not scan `claims` while its `ADD COLUMN`s hold
-- ACCESS EXCLUSIVE. No public constraint may stay unvalidated at head
-- (`epigraph-db/tests/tenancy_required.rs`,
-- `migrations_075_and_076_validate_every_tenancy_constraint`), so they are
-- validated here, in their own transaction, as 076 validates what 062/068/072
-- left `NOT VALID`.
--
-- `VALIDATE CONSTRAINT` takes SHARE UPDATE EXCLUSIVE: the scan blocks no read
-- or write of `claims`, only other DDL and VACUUM. Every row 398 found has the
-- four columns NULL, and 398's CHECKs are enforced on every INSERT and UPDATE
-- since, so the scan cannot fail on a database 398 migrated.
--
-- Idempotent (VALIDATE of a validated constraint is a no-op), and guarded on
-- the catalog so a database without either constraint skips it.
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE c text;
BEGIN
    FOREACH c IN ARRAY ARRAY['claims_retired_kind_known', 'claims_retraction_record_shape'] LOOP
        IF EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
                    WHERE conrelid = 'public.claims'::regclass
                      AND conname = c AND NOT convalidated) THEN
            EXECUTE pg_catalog.format('ALTER TABLE public.claims VALIDATE CONSTRAINT %I', c);
        END IF;
    END LOOP;
END $$;
