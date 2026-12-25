-- ===================================================================
-- 478-undo.sql: take migration 478 (objects that a table older than migration
-- 001 can lack) back out, in ONE transaction, on the migration (superuser) DSN.
--
-- ORDER: any order with the binaries. Before 475's undo, or after it (475's
-- drops the function; this file then leaves it alone).
--
-- WHAT GOES:
--   * the CHECK `evidence_signature_requires_signer`, only where 478 added it,
--     which its comment records. The one that 001 created has no such comment
--     and stays;
--   * the changed arm of `epigraph_agent_principal_reason`: 475's text returns.
--     The function then fails (42703) where `source_artifacts` has no
--     `agent_id`. A body that holds neither arm is refused (55000).
--
-- WHAT IT LEAVES: the column `edges.prov_type`, on purpose. It is nullable, an
-- older binary does not read it, and a current one fails without it. When no
-- running binary names it and it holds nothing you need:
--   ALTER TABLE public.edges DROP COLUMN prov_type;
-- And 478's `_sqlx_migrations` row, so the migrator does not run it again.
-- Idempotent.
--
-- LOCK: ACCESS EXCLUSIVE on `evidence` for a catalog change, waiting at most
-- 3 s; none where there is nothing to drop.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';
DO $$
DECLARE
    c_old CONSTANT text :=
        'WHEN EXISTS (SELECT 1 FROM public.source_artifacts x WHERE x.agent_id = p_agent)';
    c_new CONSTANT text :=
        'WHEN EXISTS (SELECT 1 FROM (SELECT NULL::uuid AS agent_id) absent
                      WHERE EXISTS (SELECT 1 FROM public.source_artifacts WHERE agent_id = p_agent))';
    v_oid oid := pg_catalog.to_regprocedure('public.epigraph_agent_principal_reason(uuid)');
    v_def text;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c
                WHERE c.conrelid = 'public.evidence'::regclass
                  AND c.contype = 'c'
                  AND c.conname = 'evidence_signature_requires_signer'
                  AND obj_description(c.oid, 'pg_constraint') = 'Restored by migration 478') THEN
        ALTER TABLE public.evidence DROP CONSTRAINT evidence_signature_requires_signer;
    END IF;
    IF v_oid IS NULL THEN
        RETURN;
    END IF;
    v_def := pg_catalog.pg_get_functiondef(v_oid);
    IF strpos(v_def, c_new) > 0 THEN
        EXECUTE replace(v_def, c_new, c_old);
    ELSIF strpos(v_def, c_old) = 0 THEN
        RAISE EXCEPTION '478-undo: epigraph_agent_principal_reason(uuid) holds neither 478''s arm '
                        'nor 475''s; undo the later migration first; nothing was changed'
            USING ERRCODE = '55000';
    END IF;
END $$;
COMMIT;
