-- ===================================================================
-- 478-undo.sql: take migration 478 (objects that a table older than migration
-- 001 can lack) back out, in ONE transaction, on the migration (superuser) DSN.
--
-- ORDER: any order with the binaries. AFTER the undo of every later migration
-- that re-states `epigraph_agent_principal_reason` (494's, for one): while such
-- a body stands this file refuses (55000) and changes nothing. Before 475's
-- undo, or after it (475's drops the function; this file then leaves it alone).
--
-- WHAT GOES:
--   * the CHECK `evidence_signature_requires_signer`, only where 478 added it,
--     which its comment records. The one that 001 created has no such comment
--     and stays;
--   * the changed arm of `epigraph_agent_principal_reason`: 475's text returns.
--     The function then fails (42703) where `source_artifacts` has no
--     `agent_id`. Only the exact body 478 leaves, or 475's (a second run),
--     is accepted, by its md5: a later body can hold 478's arm too, and
--     editing it would leave a text that the later undo does not know.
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
    v_md5 text;
BEGIN
    SELECT pg_catalog.md5(p.prosrc) INTO v_md5 FROM pg_catalog.pg_proc p WHERE p.oid = v_oid;
    -- 478's body, 475's body; no row when 475's undo dropped the function.
    IF v_md5 NOT IN ('f71658877ca57507c79c9f4e53cb898a', '758b406d78f92be6584e5e31a602e19f') THEN
        RAISE EXCEPTION '478-undo: epigraph_agent_principal_reason(uuid) (prosrc md5 %) is '
                        'neither 478''s body nor 475''s; undo the later migration first; '
                        'nothing was changed', v_md5
            USING ERRCODE = '55000';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c
                WHERE c.conrelid = 'public.evidence'::regclass
                  AND c.contype = 'c'
                  AND c.conname = 'evidence_signature_requires_signer'
                  AND obj_description(c.oid, 'pg_constraint') = 'Restored by migration 478') THEN
        ALTER TABLE public.evidence DROP CONSTRAINT evidence_signature_requires_signer;
    END IF;
    IF v_md5 = 'f71658877ca57507c79c9f4e53cb898a' THEN
        EXECUTE replace(pg_catalog.pg_get_functiondef(v_oid), c_new, c_old);
    END IF;
END $$;
COMMIT;
