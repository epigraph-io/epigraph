-- ===================================================================
-- 365-undo.sql: take migration 365 (the paragraph-claim licence guard,
-- backlog 8f7182ed) back out, in ONE transaction, on the migration
-- (superuser) DSN.
--
-- READ FIRST. Once undone, a level-2 paragraph claim of a paper whose
-- licence does not permit retention can again be made public: by
-- `publicize_claims` (MCP and POST /api/v1/claims/publicize) and by a
-- public-visibility document ingest, which then republishes the paragraph
-- verbatim to every reader, the unauthenticated public-only reader included.
-- No binary needs 365, so the undo has no binary ordering of its own.
--
-- WHAT IT DOES: drops the two triggers on `public.claims`
-- (`claims_paragraph_licence_insert`, `claims_paragraph_licence_update`), the
-- trigger on `public.edges` (`edges_ingest_record_licence`) and their two
-- trigger functions.
--
-- WHAT IT LEAVES: 365's `_sqlx_migrations` row, every row as it stands (365
-- changed no row), and 349's `epigraph_passage_retention_permitted`, which
-- 349 owns. Re-introducing 365 is a NEW migration (or a re-run of 365's text,
-- which is idempotent). This file is idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DROP TRIGGER IF EXISTS claims_paragraph_licence_insert ON public.claims;
DROP TRIGGER IF EXISTS claims_paragraph_licence_update ON public.claims;
DROP TRIGGER IF EXISTS edges_ingest_record_licence ON public.edges;
DROP FUNCTION IF EXISTS public.epigraph_paragraph_claim_licence_guard();
DROP FUNCTION IF EXISTS public.epigraph_ingest_record_licence_guard();

COMMIT;
