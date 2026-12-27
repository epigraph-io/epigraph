-- ===================================================================
-- 500-undo.sql: take migration 500 (`OPERATED_BY` and `MANUFACTURED_BY` in
-- `relation_registry`, and the enforcement of `associated_with` and
-- `tests_hypothesis`; backlog 0bd0d926) back out, in ONE transaction, on the
-- migration (superuser) DSN.
--
-- ORDER: any order with the binaries, which do not read the table. Before
-- `416-undo.sql` or after it (it then finds no table and does nothing).
--
-- WHAT GOES: the two rows and the two flags, in the SQL mirror only. A binary
-- built with 500 still refuses wrong-typed edges of the four relations: that
-- rule is in the Rust registry, and rolling the binary back lifts it.
--
-- WHAT IT LEAVES: every `edges` row (500 changed none); 500's
-- `_sqlx_migrations` row. Putting the rows back is a NEW migration. Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';
DO $$ BEGIN
    IF to_regclass('public.relation_registry') IS NOT NULL THEN
        DELETE FROM public.relation_registry
         WHERE relationship IN ('MANUFACTURED_BY', 'OPERATED_BY');
        UPDATE public.relation_registry SET enforced_on_write = false
         WHERE relationship IN ('associated_with', 'tests_hypothesis');
    END IF;
END $$;
COMMIT;
