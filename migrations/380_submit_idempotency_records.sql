-- 380_submit_idempotency_records.sql
-- A packet submission's idempotency record is durable and belongs to the
-- principal that made it (backlog 7849aac6).
--
-- ===================================================================
-- 1. WHY
-- ===================================================================
--
-- `POST /api/v1/submit/packet` accepts an optional `claim.idempotency_key`.
-- Until this file the answer to a keyed submit was kept in a per-process
-- in-memory map (`AppState::idempotency_store`, capped at 10 000 entries
-- with oldest-first eviction). Three defects followed from that:
--   * a retry after a restart, a deploy, or on another replica found no entry
--     and reached the write path again. The claim itself de-duplicates on
--     (content_hash, agent_id), so the retry was answered as a DUPLICATE of
--     the first submit, with an empty `evidence_ids` list: the caller could
--     not learn the ids its first submit had written;
--   * two concurrent submits with one key both missed the map (it was read
--     before the write and filled after it), so the second was answered the
--     same way, with a different body than the first;
--   * the cap evicted keys under load, with the same result.
--
-- ===================================================================
-- 2. WHAT THIS FILE ADDS
-- ===================================================================
--
-- `public.submit_idempotency_records`, one row per keyed submit that
-- committed:
--   principal_id     the authenticated principal the request was stamped
--                    with (the session's `epigraph_principal_id()`)
--   idempotency_key  the caller's key, at most 256 bytes (the route's own
--                    limit, `MAX_IDEMPOTENCY_KEY_LENGTH`; the CHECK is the
--                    upper bound only, as the route refuses nothing shorter)
--   response         the submit's response body, which a repeat of the key
--                    is answered with
--   created_at       when the submit committed
--
-- The primary key is (principal_id, idempotency_key): a key is the caller's,
-- unique only within that caller. Two principals that choose one key name two
-- submissions.
--
-- `principal_id` is NOT NULL. A request without a principal does not use the
-- record at all (the route skips idempotency for it, as the in-memory map
-- did); a nullable column with NULLS NOT DISTINCT would instead have made
-- every principal-less session share ONE key namespace, so one could be
-- answered with another's response.
--
-- The route writes the row on the submit's own caller-stamped transaction,
-- after the claim, trace and evidence rows and before COMMIT, so the record
-- and the writes it describes commit together or not at all. Concurrent
-- submits of one key are serialized by a transaction-scoped advisory lock on
-- (principal, key) taken at the start of that transaction; the loser then
-- finds the winner's committed row and is answered with it, writing nothing.
-- The primary key is the guarantee behind the lock: the INSERT is
-- `ON CONFLICT DO NOTHING`, and a conflict is answered the same way.
--
-- ===================================================================
-- 3. ROW SECURITY: THE PRINCIPAL'S OWN ROWS ONLY
-- ===================================================================
--
-- The response names claim, trace and evidence ids, so a row is read only by
-- the principal that wrote it: SELECT and INSERT admit exactly the rows whose
-- `principal_id` is the session principal (`=`, never IS NOT DISTINCT FROM,
-- so an unstamped session reads and writes none). One principal cannot
-- receive another's response by guessing its key, which mirrors the reporter
-- scoping of 221's outcome-report keys.
--
-- The application role gets SELECT and INSERT only: a record is never edited
-- or deleted by the request path, and no UPDATE or DELETE policy exists. An
-- elevated session writes none (126's census, refusal-only, the same three
-- policies as 221's reports; class T-SUBMIT). The route refuses an elevated
-- write before it reaches this table anyway (`begin_claim_write`).
--
-- No tenancy columns, no claim_id column and no FK to claims (the ids live
-- inside `response`), so tenancy_coverage.rs's generators do not reach this
-- table and it needs no `tenancy_exempt` row. No FK to agents either: the
-- row is the principal's own answer, not an edge in the graph, and an agent
-- row is never deleted by the request path.
--
-- ===================================================================
-- 4. RETENTION
-- ===================================================================
--
-- Nothing prunes this table yet. A row is one keyed submit's response (a
-- claim id, a trace id, up to 100 evidence ids and the claim's placement),
-- so the table grows with the keyed submit volume. A later migration may add
-- a retention window (e.g. delete rows older than N days on the maintenance
-- connection, with an index on created_at); until then a key is honoured for
-- as long as its row exists. Deleting rows by hand is safe: a deleted key's
-- next submit is a fresh submit, which the claim's own (content_hash,
-- agent_id) de-duplication still answers with the canonical claim.
--
-- Undo: docs/runbooks/380-undo.sql (drops the table and every record in it;
-- roll the binaries back first, as a binary from this change reads and writes
-- the table on every keyed submit).
SET LOCAL lock_timeout = '3s';

CREATE TABLE public.submit_idempotency_records (
    principal_id     uuid NOT NULL,
    idempotency_key  text NOT NULL CHECK (octet_length(idempotency_key) <= 256),
    response         jsonb NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT submit_idempotency_records_pkey PRIMARY KEY (principal_id, idempotency_key)
);

ALTER TABLE public.submit_idempotency_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.submit_idempotency_records FORCE ROW LEVEL SECURITY;

CREATE POLICY submit_idempotency_records_read ON public.submit_idempotency_records
    FOR SELECT TO PUBLIC
    USING (principal_id = (SELECT public.epigraph_principal_id()));
CREATE POLICY submit_idempotency_records_insert ON public.submit_idempotency_records
    FOR INSERT TO PUBLIC
    WITH CHECK (principal_id = (SELECT public.epigraph_principal_id()));

-- 126's census, refusal-only (class T-SUBMIT), as 221's reports.
CREATE POLICY submit_idempotency_records_elevated_no_insert ON public.submit_idempotency_records
    AS RESTRICTIVE FOR INSERT TO epigraph_app
    WITH CHECK (NOT (SELECT public.epigraph_is_elevated()));
CREATE POLICY submit_idempotency_records_elevated_no_update ON public.submit_idempotency_records
    AS RESTRICTIVE FOR UPDATE TO epigraph_app
    USING (NOT (SELECT public.epigraph_is_elevated()));
CREATE POLICY submit_idempotency_records_elevated_no_delete ON public.submit_idempotency_records
    AS RESTRICTIVE FOR DELETE TO epigraph_app
    USING (NOT (SELECT public.epigraph_is_elevated()));

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'REVOKE ALL ON public.submit_idempotency_records FROM epigraph_app';
        EXECUTE 'GRANT SELECT, INSERT ON public.submit_idempotency_records TO epigraph_app';
    END IF;
END
$$;

-- 166's role-holder write check, as on every table the application role
-- writes (see 221's note: a table granted to the application role after 166
-- carries none unless its own migration installs it).
CREATE TRIGGER role_agent_write_check
    BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON public.submit_idempotency_records
    FOR EACH STATEMENT EXECUTE FUNCTION public.epigraph_role_agent_write_check();

COMMENT ON TABLE public.submit_idempotency_records IS
    'One row per keyed packet submit (migration 380): the response a repeat of '
    '(principal_id, idempotency_key) is answered with. Read and written only by the '
    'principal that made the submit; never updated or deleted by the application.';
