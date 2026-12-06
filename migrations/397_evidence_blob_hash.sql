-- 397_evidence_blob_hash.sql
-- An evidence row can name the blob it rests on: `evidence.blob_hash`, a
-- nullable BLAKE3 digest (backlog 6e68279f).
--
-- ===================================================================
-- 1. WHY
--
-- An evidence row records its own text (`raw_content`) and the BLAKE3 of
-- that text (`content_hash`), but nothing names the artifact the text was
-- taken from when that artifact lives in the blob store (a PDF, a data file,
-- a figure). Two evidence rows cut from the same artifact therefore look
-- unrelated to every reader, so nothing can tell that they are not
-- independent observations. The only blob reference on evidence today is
-- free text inside `properties` (229's `manifest_blob_id`, dataset rows
-- only), which no query can group on.
--
-- ===================================================================
-- 2. THE COLUMN
--
-- `evidence.blob_hash bytea NULL`, constrained to exactly 32 bytes when set
-- (`evidence_blob_hash_is_blake3`): the raw BLAKE3 digest of the blob's
-- bytes, the same width as `content_hash`. NULL means the row names no blob,
-- which is every existing row and every row a writer that holds no blob
-- stores. The value is a content address only: nothing here checks that the
-- blob store holds a blob with that digest (that store is another service,
-- and a database constraint cannot reach it).
--
-- `ADD COLUMN` with no default is catalog-only (no rewrite). The CHECK is
-- validated against the existing rows, which are all NULL and pass; that
-- scan holds the ALTER's ACCESS EXCLUSIVE lock on `evidence` for its
-- duration, so `lock_timeout` makes a busy table fail the migration fast
-- rather than queue every evidence write behind it (229's precedent).
--
-- No index: nothing reads the column yet. No new function, trigger, policy or
-- grant: `evidence` keeps its table-level privileges and its tier-A row
-- security, which bound the new column exactly as they bound the others.
--
-- ===================================================================
-- 3. DEPLOY ORDER AND UNDO
--
-- Either order: no binary in this change reads or writes the column, and an
-- older binary never names it.
--
-- Undo: docs/runbooks/397-undo.sql (drops the column and every stored
-- digest).
-- ===================================================================

SET LOCAL lock_timeout = '5s';

ALTER TABLE public.evidence
    ADD COLUMN IF NOT EXISTS blob_hash bytea
        CONSTRAINT evidence_blob_hash_is_blake3
        CHECK (blob_hash IS NULL OR octet_length(blob_hash) = 32);

COMMENT ON COLUMN public.evidence.blob_hash IS
    'BLAKE3 digest (32 raw bytes) of the blob-store artifact this evidence rests on; NULL when it names none. A content address only: not checked against the blob store. Migration 397.';
