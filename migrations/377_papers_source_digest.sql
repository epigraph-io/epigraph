-- 377: `papers.source_digest`, the BLAKE3 digest of the exact UTF-8
-- `source_text` a Tier-1 document ingest walked, set once and never moved
-- (backlog c9c19007, split 1/3 of 7c909c49).
--
-- ===================================================================
-- 0. WHY
-- ===================================================================
--
-- A Tier-1 ingest (`structure_source` then `ingest_document_inline`, or the
-- spine) carries the verbatim source text, and every paragraph node is a
-- byte slice of it. Nothing recorded WHICH text that was, so a reader could
-- not tell whether a later copy of the document is the one the graph's
-- paragraphs were cut from. The digest commits the paper row to that text.
--
-- ===================================================================
-- 1. WHAT THIS FILE DOES
-- ===================================================================
--
--   1. `papers.source_digest text NULL`, with a CHECK that a stored value is
--      64 lowercase hex characters (`blake3::Hash::to_hex`). NULL is "no
--      Tier-1 ingest has set it": a Tier-2 paper, a paper registered by
--      `POST /api/v1/papers`, and every row written before this file.
--   2. A BEFORE UPDATE row trigger that refuses changing a non-NULL value,
--      to another value or to NULL, for every session (`PSD01`, raised as
--      the SQLSTATE `PSD01`; the paper id goes in DETAIL). Setting it from
--      NULL, and an UPDATE that leaves it as it is, pass. The trigger
--      function is SECURITY INVOKER and pins `pg_catalog, pg_temp` (271's
--      rule); it reads only OLD and NEW.
--   3. Column grants to `epigraph_app`: INSERT (source_digest), because
--      255's catalog ratchet holds the application role to INSERT on every
--      `papers` column but `licence`, and UPDATE (source_digest), because
--      the ingest walk sets it on the row it just got or created
--      (`PaperRepository::set_source_digest_if_null`). Both column-level:
--      table-level INSERT or UPDATE would re-open 255's `licence`. No other
--      grant changes.
--
-- ===================================================================
-- 2. WHAT IT CANNOT CLOSE
-- ===================================================================
--
--   * First writer wins. 246's `papers_update` admits any session on a
--     PUBLIC row, as for the fill-only title, so the first Tier-1 ingest of
--     a public document fixes its digest; a later ingest of different text
--     completes and reports `source_digest_mismatch`. The digest therefore
--     commits to the text of the FIRST Tier-1 ingest that set it, not to
--     every ingest of the document.
--   * The application DSN can set a NULL digest to any well-formed value by
--     a direct UPDATE (it cannot move a set one). The MCP surface sets only
--     the BLAKE3 of the text it walked.
--   * Operator correction of a wrong digest: as the migration (superuser)
--     login, `ALTER TABLE papers DISABLE TRIGGER papers_source_digest_immutable`,
--     the UPDATE, then `ENABLE TRIGGER`, in one transaction.
--
-- No backfill: nothing recorded the text of an earlier ingest. No policy:
-- a column adds no row (`papers` carries tenancy since 246). Deploy order:
-- migrate FIRST; a 377 binary reads and writes the column. Undo:
-- docs/runbooks/377-undo.sql.

SET LOCAL lock_timeout = '3s';

-- ===================================================================
-- 3. THE COLUMN
-- ===================================================================
ALTER TABLE public.papers ADD COLUMN IF NOT EXISTS source_digest text NULL;

ALTER TABLE public.papers DROP CONSTRAINT IF EXISTS papers_source_digest_blake3_hex;
ALTER TABLE public.papers ADD CONSTRAINT papers_source_digest_blake3_hex
    CHECK (source_digest ~ '^[0-9a-f]{64}$');

COMMENT ON COLUMN public.papers.source_digest IS
    'BLAKE3 (unkeyed, lowercase hex) of the exact UTF-8 source_text of the first '
    'Tier-1 document ingest that set it; NULL when none has. Set once: '
    'papers_source_digest_immutable refuses a change (PSD01). Migration 377.';

-- ===================================================================
-- 4. SET ONCE
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_papers_source_digest_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    RAISE EXCEPTION 'PSD01: papers.source_digest is set once; a paper''s recorded '
                    'source digest cannot be changed or cleared'
        USING ERRCODE = 'PSD01', DETAIL = OLD.id::text;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_papers_source_digest_guard() FROM PUBLIC;

DROP TRIGGER IF EXISTS papers_source_digest_immutable ON public.papers;
CREATE TRIGGER papers_source_digest_immutable BEFORE UPDATE ON public.papers
    FOR EACH ROW
    WHEN (OLD.source_digest IS NOT NULL
          AND NEW.source_digest IS DISTINCT FROM OLD.source_digest)
    EXECUTE FUNCTION public.epigraph_papers_source_digest_guard();

-- ===================================================================
-- 5. THE COLUMN GRANTS
-- ===================================================================
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT INSERT (source_digest), UPDATE (source_digest) '
                'ON public.papers TO epigraph_app';
    END IF;
END $$;
