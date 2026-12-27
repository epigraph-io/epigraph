-- ===================================================================
-- 496-undo.sql: take migration 496 (the two CHECK constraints of migration
-- 001 put back on `edges`) back out, in ONE transaction, on the migration
-- (superuser) DSN.
--
-- ORDER: any order with the binaries and with the other undo files.
--
-- WHAT GOES: `edges_no_self_loop` and `edges_relationship_not_empty`, each
-- only where 496 added it, which its comment records. A constraint that 001
-- created has no such comment and stays, so on a database built from 001 this
-- does nothing. A constraint validated by hand since then goes as well.
--
-- WHAT IT LEAVES: every `edges` row (496 changed none); 496's
-- `_sqlx_migrations` row, so the migrator does not add them again. Putting
-- them back is a NEW migration. Idempotent.
--
-- LOCK: ACCESS EXCLUSIVE on `edges` for a catalog change, waiting at most 3 s;
-- none where there is nothing to drop.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';
DO $$
DECLARE v_drop text;
BEGIN
    SELECT string_agg(format('DROP CONSTRAINT %I', c.conname), ', ' ORDER BY c.conname)
      INTO v_drop
      FROM pg_catalog.pg_constraint c
     WHERE c.conrelid = 'public.edges'::regclass
       AND c.contype = 'c'
       AND c.conname IN ('edges_no_self_loop', 'edges_relationship_not_empty')
       AND obj_description(c.oid, 'pg_constraint') = 'Restored by migration 496';
    IF v_drop IS NULL THEN
        RAISE NOTICE '496-undo: no constraint that 496 added; nothing to undo';
        RETURN;
    END IF;
    EXECUTE 'ALTER TABLE public.edges ' || v_drop;
END $$;
COMMIT;
