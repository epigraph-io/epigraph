-- 459: a prompt snapshot names its parts instead of having four file columns
-- (backlog e869518f; design note `docs/architecture/prompt-snapshot-parts.md`).
--
-- ===================================================================
-- 1. WHY
--
-- 161 gave `agent_prompt_snapshots` one column per prompt file of ONE host
-- product: `identity_md`, `global_claude_md`, `group_claude_md`,
-- `learned_md`, plus `group_folder`, `runner_version` and `host_sha`. A host
-- whose prompt is made of other pieces cannot attest it, and a fifth file
-- needs a kernel migration. The kernel only needs: which named parts, under
-- which key the host files them, and what the host says about itself.
--
-- ===================================================================
-- 2. THE CHANGE
--
-- (a) `agent_prompt_snapshot_parts (snapshot_id, part_name, blob_hash)`, one
--     row per stored part. Append-only, FORCE ROW LEVEL SECURITY, no policy
--     that admits the request role: exactly as 161's three tables.
-- (b) On `agent_prompt_snapshots`:
--       * the four file columns go (their hashes become part rows);
--       * `group_folder` becomes `context_key`: an opaque key the host
--         supplies. The kernel compares it and never interprets it;
--       * `runner_version` and `host_sha` become `host_meta`, a JSON object
--         the kernel stores and never reads for a decision;
--       * `parts_key` is the digest of the stored parts, the refused names
--         and `in_prompt` (`epigraph_prompt_parts_key`), and
--         `..._one_per_state` is now unique over (agent, context, model,
--         parts_key). A digest, not the lists: 64 names of 63 characters
--         do not fit a btree row. A trigger on the child checks, at the end
--         of every insert statement, that the snapshot's stored parts hash to
--         its parts_key, so a part cannot be added to a recorded snapshot; a
--         deferred trigger on the snapshot checks the same at commit, so a
--         snapshot cannot be recorded without its parts.
--     Every row keeps its id, so `agent_succession.snapshot_id` and
--     `paper_ingest_records` are untouched.
-- (c) `epigraph_register_agent_identity` re-stated (signature, result shape,
--     owner and ACL unchanged; delta marked `-- 459`). The document is
--       {"parts": {"<name>": <file>, ...}, "host_meta": {...},
--        "in_prompt": {...}, "group_id"?, "frames_reconciled"?}
--     with <file> as before (null, {"refused": true}, or the stored blob).
--     THE PRE-459 DOCUMENT IS STILL ACCEPTED: the four files at the top level
--     with `runner_version` and `host_sha`. Both forms of the same files give
--     the same snapshot. A document that mixes them is refused (22023).
-- (d) The readers: `epigraph_agent_prompt_history` returns the parts as
--     arrays (no binary called it for a request);
--     `epigraph_agent_prompt_history_meta` KEEPS every 268 column, derived
--     from the parts, and appends `context_key`, `host_meta` and `parts`;
--     `epigraph_agent_prompt_history_blob` looks the key up in the parts.
--     Gate, walk and the 388 group filter are unchanged.
-- (e) Four role functions that compare the folder of a snapshot read the
--     renamed column; nothing else in them changes (249, 195, 180, 264).
--
-- NOT CHANGED: `agent_succession.group_folder`, the `group_folder` key of the
-- audit rows, and `epigraph_agent_prompt_snapshot_at` (199), so a claim's
-- `prompt_snapshot` output is the same.
--
-- ===================================================================
-- 3. THE COUNT GUARD
--
-- The table must hold exactly the recorded count (`c_expected` below), which
-- the reshape was approved for; any other number refuses 55000 and changes
-- nothing. The one exception is a database that never registered an identity
-- (a fresh install, a test database). Zero rows alone does not prove that: it
-- is also what a truncated or half-restored database shows. So zero is
-- accepted only when the registration's other traces are absent too: no
-- `agent_succession` row, no `agent_prompt_blobs` row and no
-- `agent.identity_registered` security event.
-- Zero rows with any of them is refused like any other wrong count. The
-- counting role must see every row (superuser or BYPASSRLS, else 42501),
-- because row security would otherwise make a full table look empty.
--
-- MEASURE FIRST, right before deploying, as a superuser:
--   SELECT count(*) FROM agent_prompt_snapshots;
-- Every changed prompt adds a row, so the number can move. If it has,
-- 459 refuses: review the extra rows and correct the number HERE before
-- 459 has been applied anywhere it matters.
--
-- ===================================================================
-- 4. PRECONDITION, DEPLOY ORDER, UNDO
--
-- PRECONDITION. Each re-stated body must be the one this file was written
-- from (md5 of `prosrc`), else 55000 naming it and nothing applied.
--
-- DEPLOY ORDER: this migration, then the kernel binaries, then the host.
--   * A host built before 459 keeps registering (the pre-459 document), and
--     an API built before 459 keeps listing (268's columns).
--   * A kernel binary built after 459 needs it (it reads the new columns).
--   * A host that sends `parts` needs it (22023 before).
--   * The four file names in the registration and 268's derived columns are
--     compatibility only; a later migration drops them once no deployed host
--     or API uses them.
--
-- UNDO: `docs/runbooks/459-undo.sql`.
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_bad text[];
BEGIN
    SELECT array_agg(f.sig ORDER BY f.sig) INTO v_bad
      FROM (VALUES
              ('public.epigraph_register_agent_identity(bytea, uuid, text, text, text, bytea, jsonb)',
               '5a7f1f4fb43469a77a76f43476aa1727'),
              ('public.epigraph_agent_prompt_history(uuid)',
               '60d01670c08e08d2291927a148e1b520'),
              ('public.epigraph_agent_prompt_history_meta(uuid, integer, uuid, timestamptz, uuid, integer)',
               'a0964727d63ac82ef48857c008c92d04'),
              ('public.epigraph_agent_prompt_history_blob(uuid, bytea)',
               '4b1384fab224e315970fd7cb342067bb'),
              ('public.epigraph_agent_prompt_snapshots_guard()',
               '97c1987d457b09388cc6aecbd4370e06'),
              ('public.epigraph_role_derived_memberships(uuid, timestamptz)',
               '58caa9ae65e89485b4fac1bb26959fdd'),
              ('public.epigraph_role_agents_follow_lineage()',
               'f60c55756be189b751565de942d63a0a'),
              ('public.epigraph_record_legacy_succession(uuid, uuid, text, text)',
               '244787aa8352468b2d2e6c0dd458965c'),
              ('public.epigraph_restore_role_successor(text, uuid, uuid, timestamptz, text)',
               '2577cc73116e3770e52d2f959fc2ebfd')
           ) AS f(sig, want)
     WHERE (SELECT md5(p.prosrc) FROM pg_catalog.pg_proc p
             WHERE p.oid = to_regprocedure(f.sig)) IS DISTINCT FROM f.want;
    IF v_bad IS NOT NULL THEN
        RAISE EXCEPTION '459: refusing to re-state %: not the body 459 was written from '
                        '(another migration re-stated it); reconcile by hand', v_bad
            USING ERRCODE = '55000';
    END IF;
END $$;

-- A registration takes this advisory lock, reads the snapshots, then inserts
-- blobs. Taking the same lock first waits for one in flight while holding and
-- queueing for no table; snapshots before blobs is its table order, and the
-- readers'. A session that read the snapshots or the blobs in its own open
-- transaction and THEN registers can still conflict: one side is aborted
-- whole, and 459 can be run again.
DO $$ BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('epigraph.operator_links'));
END $$;
LOCK TABLE public.agent_prompt_snapshots, public.agent_prompt_blobs IN ACCESS EXCLUSIVE MODE;

-- ===================================================================
-- THE COUNT GUARD (section 3)
-- ===================================================================
DO $$
DECLARE
    c_expected constant bigint := 14;
    v_found    bigint;
    v_traces   text[];
BEGIN
    IF NOT COALESCE((SELECT r.rolsuper OR r.rolbypassrls FROM pg_catalog.pg_roles r
                      WHERE r.rolname = current_user), false) THEN
        RAISE EXCEPTION '459: role % cannot be shown to read every row of '
                        'agent_prompt_snapshots (row security is forced on it), so the count '
                        'could pass over rows it cannot see. Nothing was changed. Run as a '
                        'superuser.', current_user
            USING ERRCODE = '42501';
    END IF;
    SELECT count(*) INTO v_found FROM public.agent_prompt_snapshots;
    IF v_found = c_expected THEN
        RETURN;
    END IF;
    IF v_found = 0 THEN
        v_traces := array_remove(ARRAY[
            CASE WHEN EXISTS (SELECT 1 FROM public.agent_succession)
                 THEN 'agent_succession' END,
            CASE WHEN EXISTS (SELECT 1 FROM public.agent_prompt_blobs)
                 THEN 'agent_prompt_blobs' END,
            CASE WHEN EXISTS (SELECT 1 FROM public.security_events e
                               WHERE e.event_type = 'agent.identity_registered')
                 THEN 'security_events (agent.identity_registered)' END], NULL);
        IF cardinality(v_traces) = 0 THEN
            RETURN;  -- no identity was ever registered here
        END IF;
        RAISE EXCEPTION '459: agent_prompt_snapshots is empty, but identities were registered '
                        'here (rows in %): snapshots are missing. Nothing was changed.',
                        array_to_string(v_traces, ', ')
            USING ERRCODE = '55000';
    END IF;
    RAISE EXCEPTION '459: agent_prompt_snapshots holds % rows, not the % this reshape was '
                    'approved for. Nothing was changed.', v_found, c_expected
        USING ERRCODE = '55000',
              HINT = 'Review the rows, then correct the expected count (section 3 of 459).';
END $$;

-- ===================================================================
-- (a) THE DIGEST AND THE CHILD TABLE
-- ===================================================================
CREATE FUNCTION public.epigraph_prompt_parts_key(
    p_names text[], p_hashes bytea[], p_refused text[], p_in_prompt jsonb)
RETURNS bytea
LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog, pg_temp AS $$
    SELECT sha256(convert_to(
               COALESCE(string_agg(u.n || ':' || u.v || E'\n', '' ORDER BY u.n COLLATE "C"), '')
               || p_in_prompt::text, 'UTF8'))
      FROM (SELECT s.n, encode(s.h, 'hex') FROM unnest(p_names, p_hashes) AS s(n, h)
            UNION ALL
            SELECT r.n, 'refused' FROM unnest(p_refused) AS r(n)) AS u(n, v)
$$;
COMMENT ON FUNCTION public.epigraph_prompt_parts_key(text[], bytea[], text[], jsonb) IS
    'The digest of a prompt snapshot''s parts (459): SHA-256 of one line per part in name '
    'order, `name:blob_hash` or `name:refused`, then in_prompt as jsonb prints it.';
REVOKE EXECUTE ON FUNCTION public.epigraph_prompt_parts_key(text[], bytea[], text[], jsonb)
    FROM PUBLIC;

CREATE TABLE public.agent_prompt_snapshot_parts (
    snapshot_id uuid  NOT NULL REFERENCES public.agent_prompt_snapshots(id) ON DELETE RESTRICT,
    part_name   text  NOT NULL,
    blob_hash   bytea NOT NULL REFERENCES public.agent_prompt_blobs(blob_hash) ON DELETE RESTRICT,
    PRIMARY KEY (snapshot_id, part_name),
    CONSTRAINT agent_prompt_snapshot_parts_name CHECK (part_name ~ '^[a-z][a-z0-9_]{0,62}$')
);
COMMENT ON TABLE public.agent_prompt_snapshot_parts IS
    'The stored parts of a prompt snapshot, by the name the host gave them (459). Append-only.';

-- ===================================================================
-- (b) THE SNAPSHOT TABLE, ITS ROWS KEPT
-- ===================================================================
ALTER TABLE public.agent_prompt_snapshots
    DROP CONSTRAINT agent_prompt_snapshots_one_per_state,
    DROP CONSTRAINT agent_prompt_snapshots_refused_names,
    DROP CONSTRAINT agent_prompt_snapshots_refused_has_no_blob,
    DROP CONSTRAINT agent_prompt_snapshots_meta;
ALTER TABLE public.agent_prompt_snapshots RENAME COLUMN group_folder TO context_key;
ALTER TABLE public.agent_prompt_snapshots
    RENAME CONSTRAINT agent_prompt_snapshots_group_folder TO agent_prompt_snapshots_context_key;
ALTER TABLE public.agent_prompt_snapshots
    ADD COLUMN host_meta jsonb NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN parts_key bytea;

INSERT INTO public.agent_prompt_snapshot_parts (snapshot_id, part_name, blob_hash)
SELECT s.id, f.part_name, f.blob_hash
  FROM public.agent_prompt_snapshots s
 CROSS JOIN LATERAL (VALUES ('identity_md', s.identity_md),
                            ('global_claude_md', s.global_claude_md),
                            ('group_claude_md', s.group_claude_md),
                            ('learned_md', s.learned_md)) AS f(part_name, blob_hash)
 WHERE f.blob_hash IS NOT NULL;

-- The one rewrite of recorded rows: derived columns only, ids and times kept.
ALTER TABLE public.agent_prompt_snapshots DISABLE TRIGGER agent_prompt_snapshots_guard;
UPDATE public.agent_prompt_snapshots s
   SET host_meta = jsonb_strip_nulls(jsonb_build_object('runner_version', s.runner_version,
                                                        'host_sha', s.host_sha)),
       blob_refused = ARRAY(SELECT r.n FROM unnest(s.blob_refused) AS r(n)
                             ORDER BY r.n COLLATE "C"),
       parts_key = (SELECT public.epigraph_prompt_parts_key(
                               COALESCE(array_agg(p.part_name), '{}'::text[]),
                               COALESCE(array_agg(p.blob_hash), '{}'::bytea[]),
                               s.blob_refused, s.in_prompt)
                      FROM public.agent_prompt_snapshot_parts p
                     WHERE p.snapshot_id = s.id);
ALTER TABLE public.agent_prompt_snapshots ENABLE TRIGGER agent_prompt_snapshots_guard;

ALTER TABLE public.agent_prompt_snapshots
    ALTER COLUMN parts_key SET NOT NULL,
    DROP COLUMN identity_md,
    DROP COLUMN global_claude_md,
    DROP COLUMN group_claude_md,
    DROP COLUMN learned_md,
    DROP COLUMN runner_version,
    DROP COLUMN host_sha,
    ADD CONSTRAINT agent_prompt_snapshots_refused_names CHECK (
        COALESCE(array_ndims(blob_refused), 1) = 1
        AND array_position(blob_refused, NULL) IS NULL
        AND array_to_string(blob_refused, ',')
            ~ '^([a-z][a-z0-9_]{0,62}(,[a-z][a-z0-9_]{0,62})*)?$'
        -- One name per element: not {''}, not {'a,b'}.
        AND cardinality(string_to_array(array_to_string(blob_refused, ','), ','))
            = cardinality(blob_refused)),
    ADD CONSTRAINT agent_prompt_snapshots_host_meta CHECK (
        jsonb_typeof(host_meta) = 'object' AND length(host_meta::text) <= 4096),
    ADD CONSTRAINT agent_prompt_snapshots_parts_key CHECK (octet_length(parts_key) = 32),
    ADD CONSTRAINT agent_prompt_snapshots_one_per_state UNIQUE
        (agent_id, context_key, model, parts_key);
COMMENT ON COLUMN public.agent_prompt_snapshots.context_key IS
    'The key the host files this prompt under (459; 161''s group_folder). Opaque: compared, '
    'never interpreted.';
COMMENT ON COLUMN public.agent_prompt_snapshots.host_meta IS
    'What the host says about itself at the FIRST start in this state (459), e.g. its versions. '
    'Stored and shown; no decision reads it.';
COMMENT ON COLUMN public.agent_prompt_snapshots.parts_key IS
    'epigraph_prompt_parts_key of the snapshot''s part rows, blob_refused and in_prompt (459).';

-- The child is closed once the backfill is in: append-only for every role, and
-- a snapshot's parts are written whole, in one statement.
CREATE TRIGGER agent_prompt_snapshot_parts_append_only
    BEFORE UPDATE OR DELETE ON public.agent_prompt_snapshot_parts
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_agent_lineage_append_only();
CREATE TRIGGER agent_prompt_snapshot_parts_no_truncate
    BEFORE TRUNCATE ON public.agent_prompt_snapshot_parts
    FOR EACH STATEMENT EXECUTE FUNCTION public.epigraph_agent_lineage_append_only();

CREATE FUNCTION public.epigraph_agent_prompt_parts_whole()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = public, pg_temp AS $$
DECLARE
    v_bad uuid;
BEGIN
    SELECT n.snapshot_id INTO v_bad
      FROM (SELECT DISTINCT np.snapshot_id FROM new_parts np) n
      -- LEFT: a snapshot this role cannot see is refused, not skipped.
      LEFT JOIN public.agent_prompt_snapshots s ON s.id = n.snapshot_id
     WHERE s.id IS NULL
        OR s.parts_key IS DISTINCT FROM (
               SELECT public.epigraph_prompt_parts_key(array_agg(p.part_name),
                                                       array_agg(p.blob_hash),
                                                       s.blob_refused, s.in_prompt)
                 FROM public.agent_prompt_snapshot_parts p
                WHERE p.snapshot_id = n.snapshot_id)
        OR EXISTS (SELECT 1 FROM public.agent_prompt_snapshot_parts p
                    WHERE p.snapshot_id = n.snapshot_id
                      AND p.part_name = ANY (s.blob_refused))
     LIMIT 1;
    IF v_bad IS NOT NULL THEN
        RAISE EXCEPTION 'agent_prompt_snapshot_parts: the parts of snapshot % are not the set '
                        'its parts_key names, or name a refused part (migration 459)', v_bad
            USING ERRCODE = '55000';
    END IF;
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_agent_prompt_parts_whole() FROM PUBLIC;
CREATE TRIGGER agent_prompt_snapshot_parts_whole
    AFTER INSERT ON public.agent_prompt_snapshot_parts
    REFERENCING NEW TABLE AS new_parts
    FOR EACH STATEMENT EXECUTE FUNCTION public.epigraph_agent_prompt_parts_whole();

-- The other direction: a snapshot whose parts were never written would keep
-- its state's key, and every later registration of that state would find it.
-- Deferred: the snapshot row is written before its parts. A definer: a
-- deferred trigger runs as the session's role at COMMIT, which may see no part.
CREATE FUNCTION public.epigraph_agent_prompt_snapshot_has_its_parts()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NEW.parts_key IS DISTINCT FROM (
           SELECT public.epigraph_prompt_parts_key(
                      COALESCE(array_agg(p.part_name), '{}'::text[]),
                      COALESCE(array_agg(p.blob_hash), '{}'::bytea[]),
                      NEW.blob_refused, NEW.in_prompt)
             FROM public.agent_prompt_snapshot_parts p
            WHERE p.snapshot_id = NEW.id)
    THEN
        RAISE EXCEPTION 'agent_prompt_snapshots: snapshot % is committed without the parts its '
                        'parts_key names (migration 459)', NEW.id
            USING ERRCODE = '55000';
    END IF;
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_agent_prompt_snapshot_has_its_parts() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER agent_prompt_snapshots_has_its_parts
    AFTER INSERT ON public.agent_prompt_snapshots
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_agent_prompt_snapshot_has_its_parts();

ALTER TABLE public.agent_prompt_snapshot_parts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.agent_prompt_snapshot_parts FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_prompt_snapshot_parts_definer_read ON public.agent_prompt_snapshot_parts
    FOR SELECT
    USING ((SELECT public.epigraph_bypass()) OR (SELECT public.epigraph_definer_bypass()));
CREATE POLICY agent_prompt_snapshot_parts_definer_insert ON public.agent_prompt_snapshot_parts
    FOR INSERT
    WITH CHECK ((SELECT public.epigraph_definer_bypass()));

-- ===================================================================
-- THE GUARD (388's body; delta: the reshaped columns)
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_agent_prompt_snapshots_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = public, pg_temp AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'agent_prompt_snapshots: rows are never deleted (migration 161)'
            USING ERRCODE = '55000';
    END IF;
    IF (NEW.id, NEW.agent_id, NEW.context_key, NEW.model, NEW.prompt_hash, NEW.parts_key,
        NEW.in_prompt, NEW.blob_refused, NEW.host_meta, NEW.first_seen)  -- 459
       IS DISTINCT FROM
       (OLD.id, OLD.agent_id, OLD.context_key, OLD.model, OLD.prompt_hash, OLD.parts_key,
        OLD.in_prompt, OLD.blob_refused, OLD.host_meta, OLD.first_seen)
       OR NEW.last_seen < OLD.last_seen THEN
        RAISE EXCEPTION 'agent_prompt_snapshots: only last_seen may change, and only forward '
                        '(migration 161)'
            USING ERRCODE = '55000';
    END IF;
    -- 388: the group is recorded once (from none to one), never changed or
    -- cleared.
    IF OLD.group_id IS NOT NULL AND NEW.group_id IS DISTINCT FROM OLD.group_id THEN
        RAISE EXCEPTION 'agent_prompt_snapshots: a recorded group_id never changes (migration 388)'
            USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END $$;

-- ===================================================================
-- (c) THE REGISTRATION (424's body; delta marked `-- 459`)
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_register_agent_identity(
    p_identity_pubkey bytea,
    p_parent_agent    uuid,
    p_model           text,
    p_prompt_hash     text,
    p_group_folder    text,
    p_signing_pubkey  bytea,
    p_snapshot        jsonb)
RETURNS TABLE (agent_id uuid,
               agent_created boolean,
               succession_created boolean,
               snapshot_id uuid,
               snapshot_created boolean,
               signing_key_registered boolean,
               operator_id uuid,
               inherited boolean,
               link_live boolean,
               inherit_reason text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = public, pg_temp AS $$
#variable_conflict use_column
DECLARE
    -- 459: the four part names of the pre-459 document, accepted at its top
    -- level until every host sends `parts`.
    c_legacy     constant text[] := ARRAY['identity_md', 'global_claude_md',
                                          'group_claude_md', 'learned_md'];
    v_legacy     boolean;  -- 459
    v_parts      jsonb;  -- 459
    v_host_meta  jsonb;  -- 459
    v_name       text;  -- 459
    v_names      text[] := '{}';  -- 459
    v_hashes     bytea[] := '{}';  -- 459
    v_parts_key  bytea;  -- 459
    v_child      uuid;
    v_props      jsonb;
    v_parent     uuid := p_parent_agent;
    v_created    boolean := false;
    v_succ_rows  integer := 0;
    v_snapshot   uuid;
    v_snap_new   boolean := false;
    v_key_new    boolean := false;
    v_parent_op  uuid;
    v_child_op   uuid;
    v_inherited  boolean := false;
    v_reason     text;
    v_in_prompt  jsonb;
    v_refused    text[] := '{}';
    v_entry      jsonb;
    v_hash       bytea;
    v_size       integer;
    v_stored     integer;
    v_unknown    text[];
    v_live       boolean;
    v_link_live  boolean;
    v_personal   uuid;
    v_fk         record;
    v_hit        boolean;
    v_binding    text;
    v_bound      bytea;
    v_rec_model  text;
    v_rec_hash   text;
    v_roles_new  integer := 0;  -- 166
    v_shared     boolean := false;  -- 166
    v_withheld   integer := 0;  -- 180
    v_group      uuid;  -- 388
    v_prev_group uuid;  -- 388
    v_group_set  boolean := false;  -- 388
    v_group_diff boolean := false;  -- 388
    v_reconciled boolean := false;  -- 424
    v_frame      bytea;  -- 424
    v_stored_frame bytea;  -- 424
    v_conflicts  jsonb := '[]'::jsonb;  -- 424
BEGIN
    -- Inputs.
    IF p_identity_pubkey IS NULL OR octet_length(p_identity_pubkey) <> 32 THEN
        RAISE EXCEPTION 'epigraph_register_agent_identity: the identity public key must be 32 bytes'
            USING ERRCODE = '22023';
    END IF;
    IF p_model IS NULL OR btrim(p_model) = '' OR length(p_model) > 255 THEN
        RAISE EXCEPTION 'epigraph_register_agent_identity: a model is required'
            USING ERRCODE = '22023';
    END IF;
    IF p_prompt_hash IS NULL OR p_prompt_hash !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'epigraph_register_agent_identity: the prompt hash must be 64 lowercase hex '
                        'characters'
            USING ERRCODE = '22023';
    END IF;
    IF p_group_folder IS NULL OR p_group_folder = '' OR length(p_group_folder) > 255 THEN
        RAISE EXCEPTION 'epigraph_register_agent_identity: a group folder is required'
            USING ERRCODE = '22023';
    END IF;
    IF p_signing_pubkey IS NOT NULL AND octet_length(p_signing_pubkey) <> 32 THEN
        RAISE EXCEPTION 'epigraph_register_agent_identity: the signing public key must be 32 bytes'
            USING ERRCODE = '22023';
    END IF;
    IF p_signing_pubkey = p_identity_pubkey THEN
        RAISE EXCEPTION 'epigraph_register_agent_identity: the signing key must not be the '
                        'identity key'
            USING ERRCODE = '22023';
    END IF;
    IF p_snapshot IS NULL OR jsonb_typeof(p_snapshot) <> 'object' THEN
        RAISE EXCEPTION 'epigraph_register_agent_identity: the snapshot must be a JSON object'
            USING ERRCODE = '22023';
    END IF;
    -- 459: two forms, never mixed. `parts` + `host_meta`, or the pre-459 four
    -- top-level files + `runner_version` + `host_sha`.
    v_legacy := NOT (p_snapshot ? 'parts' OR p_snapshot ? 'host_meta');
    SELECT array_agg(k ORDER BY k) INTO v_unknown
      FROM jsonb_object_keys(p_snapshot) AS k
     WHERE k <> ALL (ARRAY['in_prompt', 'group_id', 'frames_reconciled']  -- 388, 424
                     || CASE WHEN v_legacy
                             THEN c_legacy || ARRAY['runner_version', 'host_sha']
                             ELSE ARRAY['parts', 'host_meta'] END);  -- 459
    IF v_unknown IS NOT NULL THEN
        RAISE EXCEPTION 'epigraph_register_agent_identity: unknown snapshot keys %', v_unknown
            USING ERRCODE = '22023';
    END IF;
    -- 459: both forms become one: the parts by name, and the host's metadata.
    IF v_legacy THEN
        SELECT COALESCE(jsonb_object_agg(k, p_snapshot -> k), '{}'::jsonb) INTO v_parts
          FROM unnest(c_legacy) AS k
         WHERE p_snapshot ? k;
        v_host_meta := jsonb_strip_nulls(jsonb_build_object(
                           'runner_version', p_snapshot ->> 'runner_version',
                           'host_sha', p_snapshot ->> 'host_sha'));
        IF length(p_snapshot ->> 'runner_version') > 255
           OR length(p_snapshot ->> 'host_sha') > 255 THEN
            RAISE EXCEPTION 'epigraph_register_agent_identity: snapshot.runner_version and '
                            'snapshot.host_sha are at most 255 characters'
                USING ERRCODE = '22023';
        END IF;
    ELSE
        v_parts := p_snapshot -> 'parts';
        -- As sent; absent or null is no metadata.
        v_host_meta := COALESCE(NULLIF(p_snapshot -> 'host_meta', 'null'::jsonb), '{}'::jsonb);
    END IF;
    IF v_parts IS NULL OR jsonb_typeof(v_parts) <> 'object' THEN
        RAISE EXCEPTION 'epigraph_register_agent_identity: snapshot.parts must be a JSON object'
            USING ERRCODE = '22023';
    END IF;
    IF jsonb_typeof(v_host_meta) <> 'object' OR length(v_host_meta::text) > 4096 THEN
        RAISE EXCEPTION 'epigraph_register_agent_identity: snapshot.host_meta must be a JSON '
                        'object of at most 4096 characters'
            USING ERRCODE = '22023';
    END IF;
    IF (SELECT count(*) FROM jsonb_object_keys(v_parts)) > 64 THEN
        RAISE EXCEPTION 'epigraph_register_agent_identity: a snapshot has at most 64 parts'
            USING ERRCODE = '22023';
    END IF;
    SELECT array_agg(k ORDER BY k) INTO v_unknown
      FROM jsonb_object_keys(v_parts) AS k
     WHERE k !~ '^[a-z][a-z0-9_]{0,62}$';
    IF v_unknown IS NOT NULL THEN
        RAISE EXCEPTION 'epigraph_register_agent_identity: a part name is lowercase letters, '
                        'digits and underscores, a letter first, at most 63: %', v_unknown
            USING ERRCODE = '22023';
    END IF;
    -- 424: a writer that read every stored frame under the hashes it sends
    -- (epigraph_agent_prompt_stored_frame), verified it, and sends it back.
    IF p_snapshot ? 'frames_reconciled' THEN
        IF jsonb_typeof(p_snapshot -> 'frames_reconciled') IS DISTINCT FROM 'boolean' THEN
            RAISE EXCEPTION 'epigraph_register_agent_identity: snapshot.frames_reconciled must '
                            'be a boolean'
                USING ERRCODE = '22023';
        END IF;
        v_reconciled := (p_snapshot ->> 'frames_reconciled')::boolean;
    END IF;
    v_in_prompt := p_snapshot -> 'in_prompt';
    IF v_in_prompt IS NULL OR jsonb_typeof(v_in_prompt) <> 'object' THEN
        RAISE EXCEPTION 'epigraph_register_agent_identity: snapshot.in_prompt must be a JSON object'
            USING ERRCODE = '22023';
    END IF;
    -- 388: the tenancy group of the snapshot's folder, when the host knows
    -- it (absent or null: unknown, and the snapshot is then readable by
    -- admins only). Malformed, or naming no group: refused, nothing written.
    IF jsonb_typeof(p_snapshot -> 'group_id') IS DISTINCT FROM 'null'
       AND p_snapshot ? 'group_id' THEN
        IF jsonb_typeof(p_snapshot -> 'group_id') <> 'string'
           OR NOT COALESCE(p_snapshot ->> 'group_id'
                           ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
                           false) THEN
            RAISE EXCEPTION 'epigraph_register_agent_identity: snapshot.group_id must be null or '
                            'a group uuid'
                USING ERRCODE = '22023';
        END IF;
        v_group := (p_snapshot ->> 'group_id')::uuid;
        IF NOT EXISTS (SELECT 1 FROM public.groups g WHERE g.id = v_group) THEN
            RAISE EXCEPTION 'epigraph_register_agent_identity: snapshot.group_id % names no group',
                            v_group
                USING ERRCODE = '22023';
        END IF;
    END IF;

    -- Every link write and every registration, one at a time (107 section 10).
    PERFORM pg_advisory_xact_lock(hashtext('epigraph.operator_links'));

    -- The parent. Equal to the child (same key): no lineage to record.
    IF v_parent IS NOT NULL THEN
        IF NOT EXISTS (SELECT 1 FROM public.agents a WHERE a.id = v_parent) THEN
            RAISE EXCEPTION 'epigraph_register_agent_identity: parent % does not exist', v_parent
                USING ERRCODE = '22023';
        END IF;
        IF EXISTS (SELECT 1 FROM public.agents a
                    WHERE a.id = v_parent AND a.public_key = p_identity_pubkey) THEN
            v_parent := NULL;
        -- 180: a legacy fleet identity (agent_type 'human' by the old create
        -- path's column default, a LIVE operator link, a backfilled
        -- identity-legacy key, and no human marker) is an LLM agent too; see
        -- `epigraph_is_legacy_fleet_parent`.
        ELSIF (NOT EXISTS (SELECT 1 FROM public.agents a
                            WHERE a.id = v_parent
                              AND (a.key_kind = 'derived' OR a.properties ? 'llm_model')
                              AND a.agent_type IS DISTINCT FROM 'human')
               AND NOT public.epigraph_is_legacy_fleet_parent(v_parent))  -- 180
              OR public.epigraph_is_human_operator(v_parent) THEN
            RAISE EXCEPTION 'AID03: parent % is not an LLM agent', v_parent
                USING ERRCODE = 'AID03',
                      HINT = 'A parent is the identity the host last registered for this group.';
        END IF;
    END IF;

    -- 1. Find or create the agent by its identity key.
    SELECT a.id, a.properties INTO v_child, v_props
      FROM public.agents a WHERE a.public_key = p_identity_pubkey;
    IF v_child IS NULL THEN
        INSERT INTO public.agents (public_key, agent_type, key_kind, properties)
        VALUES (p_identity_pubkey, 'llm', 'derived',
                jsonb_build_object('llm_model', p_model, 'llm_prompt_hash', p_prompt_hash,
                                   'source', 'epiclaw'))
        RETURNING id INTO v_child;
        v_created := true;
    ELSE
        IF NOT EXISTS (SELECT 1 FROM public.agent_succession s WHERE s.child_agent_id = v_child)
           AND NOT EXISTS (SELECT 1 FROM public.agent_prompt_snapshots s
                            WHERE s.agent_id = v_child)
           AND EXISTS (SELECT 1 FROM public.claims c WHERE c.agent_id = v_child) THEN
            RAISE EXCEPTION 'AID05: agent % has authored claims and was never registered; it is '
                            'not an EpiClaw identity to adopt', v_child
                USING ERRCODE = 'AID05';
        END IF;
        -- AID09: a never-registered agent is adopted only when it is FRESH,
        -- decided by a GENERIC scan rather than a list, so a binding table
        -- added later fails closed without touching this function. Fresh means
        -- no row in any table references the agent through a foreign key into
        -- `agents`, except:
        --   * its GENUINE personal group (`kind 'personal'`, the personal
        --     did_key, created by the agent itself) and its own membership of
        --     that group, which is the shape epigraph-mcp creates when it meets
        --     an identity before the host registers it;
        --   * its own `identity-legacy` key (the 161 backfill);
        --   * audit rows (`security_events`), which bind nothing;
        --   * `claims`, which AID05 already decides.
        -- It also refuses the two bindings no foreign key into `agents` can
        -- see: being an OAuth client's owner, and sharing the personal group
        -- with any other member.
        IF NOT EXISTS (SELECT 1 FROM public.agent_succession s WHERE s.child_agent_id = v_child)
           AND NOT EXISTS (SELECT 1 FROM public.agent_prompt_snapshots s
                            WHERE s.agent_id = v_child) THEN
            SELECT g.id INTO v_personal
              FROM public.groups g
             WHERE g.did_key = 'did:epigraph:personal:' || v_child::text
               AND g.kind = 'personal'
               AND g.created_by_agent_id = v_child;
            FOR v_fk IN
                SELECT c.conrelid AS rel, a.attname AS col
                  FROM pg_catalog.pg_constraint c
                  JOIN pg_catalog.pg_attribute a
                    ON a.attrelid = c.conrelid AND a.attnum = c.conkey[1]
                 WHERE c.contype = 'f'
                   AND c.confrelid = 'public.agents'::regclass
                   AND array_length(c.conkey, 1) = 1
                   AND c.conrelid NOT IN ('public.security_events'::regclass,
                                          'public.claims'::regclass)
                 ORDER BY c.conrelid::regclass::text, a.attname
            LOOP
                -- A table this owner cannot read is not "unbound": fail closed.
                BEGIN
                EXECUTE format(
                    'SELECT EXISTS (SELECT 1 FROM %s WHERE %I = $1%s)',
                    v_fk.rel::regclass, v_fk.col,
                    CASE
                        WHEN v_fk.rel = 'public.groups'::regclass
                            THEN ' AND id IS DISTINCT FROM $2'
                        WHEN v_fk.rel = 'public.group_memberships'::regclass
                            THEN ' AND group_id IS DISTINCT FROM $2'
                        WHEN v_fk.rel = 'public.agent_keys'::regclass
                             AND v_fk.col = 'agent_id'
                            THEN ' AND key_type <> ''identity-legacy'''
                        ELSE ''
                    END)
                  INTO v_hit
                  USING v_child, v_personal;
                EXCEPTION WHEN insufficient_privilege THEN
                    v_hit := true;
                END;
                IF v_hit THEN
                    v_binding := v_fk.rel::regclass::text || '.' || v_fk.col;
                    EXIT;
                END IF;
            END LOOP;
            IF v_binding IS NULL AND EXISTS (SELECT 1 FROM public.oauth_clients oc
                                            WHERE oc.owner_id = v_child) THEN
                v_binding := 'oauth_clients.owner_id';
            END IF;
            IF v_binding IS NULL AND v_personal IS NOT NULL
               AND EXISTS (SELECT 1 FROM public.group_memberships m
                            WHERE m.group_id = v_personal AND m.agent_id <> v_child) THEN
                v_binding := 'another member of its personal group';
            END IF;
            IF v_binding IS NOT NULL THEN
                RAISE EXCEPTION 'AID09: agent % was never registered and is not fresh (bound '
                                'through %); it is not an EpiClaw identity to adopt',
                                v_child, v_binding
                    USING ERRCODE = 'AID09';
            END IF;
        END IF;
        -- What the identity was registered under: its earliest snapshot.
        SELECT s.model, s.prompt_hash INTO v_rec_model, v_rec_hash
          FROM public.agent_prompt_snapshots s
         WHERE s.agent_id = v_child
         ORDER BY s.first_seen, s.id
         LIMIT 1;
        IF FOUND AND (v_rec_model IS DISTINCT FROM p_model
                      OR v_rec_hash IS DISTINCT FROM p_prompt_hash) THEN
            RAISE EXCEPTION 'epigraph_register_agent_identity: agent % is registered under another '
                            'model or prompt hash; the identity key is a function of both',
                            v_child
                USING ERRCODE = '22023';
        END IF;
        -- Display only, re-asserted (and only written when it differs, so a
        -- repeat start writes nothing here).
        IF v_props ->> 'llm_model' IS DISTINCT FROM p_model
           OR v_props ->> 'llm_prompt_hash' IS DISTINCT FROM p_prompt_hash THEN
            UPDATE public.agents a
               SET properties = COALESCE(a.properties, '{}'::jsonb)
                                || jsonb_build_object('llm_model', p_model,
                                                      'llm_prompt_hash', p_prompt_hash),
                   updated_at = now()
             WHERE a.id = v_child;
        END IF;
    END IF;

    -- 2. The blobs, then the snapshot (D4).
    -- 459: in name order, so one part set and one refused set have one form.
    FOR v_name, v_entry IN
        SELECT p.key, p.value FROM jsonb_each(v_parts) AS p ORDER BY p.key COLLATE "C"
    LOOP
        CONTINUE WHEN v_entry IS NULL OR jsonb_typeof(v_entry) = 'null';
        IF jsonb_typeof(v_entry) <> 'object' THEN
            RAISE EXCEPTION 'epigraph_register_agent_identity: snapshot.% must be null or an object',
                            v_name
                USING ERRCODE = '22023';
        END IF;
        IF v_entry ? 'refused' THEN
            IF v_entry <> '{"refused": true}'::jsonb THEN
                RAISE EXCEPTION 'epigraph_register_agent_identity: a refused file is exactly '
                                '{"refused": true} (snapshot.%)', v_name
                    USING ERRCODE = '22023';
            END IF;
            v_refused := v_refused || v_name;
            CONTINUE;
        END IF;
        IF (SELECT array_agg(k ORDER BY k) FROM jsonb_object_keys(v_entry) AS k)
           IS DISTINCT FROM ARRAY['blob_hash', 'codec', 'content', 'raw_size']
           OR v_entry ->> 'codec' IS DISTINCT FROM 'zstd'
           OR NOT COALESCE(v_entry ->> 'blob_hash' ~ '^[0-9a-f]{64}$', false)
           OR jsonb_typeof(v_entry -> 'raw_size') IS DISTINCT FROM 'number'
           OR NOT COALESCE(v_entry ->> 'content' ~ '^([0-9a-f]{2})+$', false) THEN
            RAISE EXCEPTION 'epigraph_register_agent_identity: snapshot.% must be '
                            '{blob_hash: 64 hex, raw_size: integer, codec: "zstd", content: hex}',
                            v_name
                USING ERRCODE = '22023';
        END IF;
        v_hash := decode(v_entry ->> 'blob_hash', 'hex');
        v_size := (v_entry ->> 'raw_size')::integer;
        v_frame := decode(v_entry ->> 'content', 'hex');  -- 424
        INSERT INTO public.agent_prompt_blobs (blob_hash, codec, raw_size, content)
        VALUES (v_hash, 'zstd', v_size, v_frame)  -- 424: v_frame
        ON CONFLICT (blob_hash) DO NOTHING;
        IF NOT FOUND THEN
            SELECT b.raw_size, b.content INTO v_stored, v_stored_frame  -- 424: and the frame
              FROM public.agent_prompt_blobs b
             WHERE b.blob_hash = v_hash;
            IF v_stored IS DISTINCT FROM v_size THEN
                RAISE EXCEPTION 'epigraph_register_agent_identity: blob % is stored with a '
                                'different size; refusing to record it',
                                v_entry ->> 'blob_hash'
                    USING ERRCODE = '22023';
            END IF;
            -- 424: a frame other than the stored one. The same text compressed
            -- another way, or other text under this key: only a writer that
            -- decompresses can tell. A reconciled document must carry the
            -- stored bytes (another writer stored a frame since it read), so
            -- it is refused; otherwise the stored frame is kept, as before,
            -- and the conflict is recorded (step 6).
            IF v_stored_frame IS DISTINCT FROM v_frame THEN
                IF v_reconciled THEN
                    RAISE EXCEPTION 'AID11: blob % is stored as a different frame than the '
                                    'reconciled document sends (snapshot.%); read it again',
                                    v_entry ->> 'blob_hash', v_name
                        USING ERRCODE = 'AID11';
                END IF;
                v_conflicts := v_conflicts || jsonb_build_array(jsonb_build_object(
                    'file', v_name,
                    'blob_hash', v_entry ->> 'blob_hash',
                    'stored_frame_sha256', encode(pg_catalog.sha256(v_stored_frame), 'hex'),
                    'sent_frame_sha256', encode(pg_catalog.sha256(v_frame), 'hex')));
            END IF;
        END IF;
        v_names := v_names || v_name;
        v_hashes := v_hashes || v_hash;
    END LOOP;

    -- 459: also over the refused names and in_prompt: the whole state.
    v_parts_key := public.epigraph_prompt_parts_key(v_names, v_hashes, v_refused, v_in_prompt);
    INSERT INTO public.agent_prompt_snapshots
           (agent_id, context_key, model, prompt_hash, parts_key, in_prompt, blob_refused,
            host_meta, group_id)  -- 388, 459
    VALUES (v_child, p_group_folder, p_model, p_prompt_hash, v_parts_key, v_in_prompt,
            v_refused, v_host_meta, v_group)
    ON CONFLICT ON CONSTRAINT agent_prompt_snapshots_one_per_state DO NOTHING
    RETURNING id INTO v_snapshot;
    IF v_snapshot IS NOT NULL THEN
        v_snap_new := true;
        -- 459: every part in ONE statement: the table's trigger checks the
        -- set against the snapshot's parts_key at its end.
        INSERT INTO public.agent_prompt_snapshot_parts (snapshot_id, part_name, blob_hash)
        SELECT v_snapshot, u.n, u.h FROM unnest(v_names, v_hashes) AS u(n, h);
        v_group_set := v_group IS NOT NULL;  -- 388
    ELSE
        SELECT s.id, s.group_id INTO v_snapshot, v_prev_group  -- 388: and its group
          FROM public.agent_prompt_snapshots s
         WHERE s.agent_id = v_child AND s.context_key = p_group_folder AND s.model = p_model
           AND s.parts_key = v_parts_key;  -- 459
        -- 388: a snapshot recorded with no group takes the first group the
        -- host names for it; a recorded group is never changed (the guard).
        v_group_set := v_prev_group IS NULL AND v_group IS NOT NULL;
        -- 388: the host names a group other than the recorded one (the
        -- folder moved groups): the recorded group is kept, and the
        -- mismatch is audited so it can be seen.
        v_group_diff := v_prev_group IS NOT NULL AND v_group IS NOT NULL
                        AND v_prev_group <> v_group;
        UPDATE public.agent_prompt_snapshots s
           SET last_seen = GREATEST(s.last_seen, now()),
               group_id = COALESCE(s.group_id, v_group)
         WHERE s.id = v_snapshot;
    END IF;

    -- 3. The succession, and the display parent.
    IF v_parent IS NOT NULL THEN
        INSERT INTO public.agent_succession (child_agent_id, parent_agent_id, group_folder,
                                             snapshot_id)
        VALUES (v_child, v_parent, p_group_folder, v_snapshot)
        ON CONFLICT DO NOTHING;
        GET DIAGNOSTICS v_succ_rows = ROW_COUNT;
        UPDATE public.agents a SET parent_agent_id = v_parent, updated_at = now()
         WHERE a.id = v_child AND a.parent_agent_id IS NULL;
    END IF;

    -- 4. The signing key (D2). The same key again is a no-op and is checked
    -- against nothing else, so a copy of it that someone records elsewhere
    -- once it is public cannot block the identity. A fresh binding must be
    -- bound nowhere as an attested key (this agent's rotated or revoked keys
    -- included: a key is never re-activated) and be no agent's identity key.
    IF p_signing_pubkey IS NOT NULL THEN
        SELECT k.public_key INTO v_bound
          FROM public.agent_keys k
         WHERE k.agent_id = v_child AND k.key_type = 'signing' AND k.status = 'active';
        IF v_bound IS NULL THEN
            IF EXISTS (SELECT 1 FROM public.agent_keys k
                        WHERE k.public_key = p_signing_pubkey
                          AND lower(btrim(k.key_type)) IN ('signing', 'identity-legacy'))
               OR EXISTS (SELECT 1 FROM public.agents a WHERE a.public_key = p_signing_pubkey) THEN
                RAISE EXCEPTION 'epigraph_register_agent_identity: the signing key is already bound '
                                '(to another agent, or to this one before a rotation or revocation)'
                    USING ERRCODE = '22023';
            END IF;
            INSERT INTO public.agent_keys (agent_id, public_key, key_type, status)
            VALUES (v_child, p_signing_pubkey, 'signing', 'active');
            v_key_new := true;
        ELSIF v_bound <> p_signing_pubkey THEN
            RAISE EXCEPTION 'AID08: agent % already has a different active signing key; nothing '
                            'was recorded', v_child
                USING ERRCODE = 'AID08',
                      HINT = 'Revoking a bound signing key is a maintenance act; the host then '
                             'registers its new key.';
        END IF;
    END IF;

    -- 5. Inherit the link.
    v_child_op := public.epigraph_human_of(v_child, false);
    IF v_parent IS NULL THEN
        v_reason := 'no_parent';
    ELSE
        v_parent_op := public.epigraph_human_of(v_parent, true);
        IF v_parent_op IS NULL THEN
            v_reason := CASE WHEN EXISTS (SELECT 1 FROM public.operator_links l
                                           WHERE l.agent_id = v_parent AND l.retired)
                             THEN 'parent_link_retired'
                             ELSE 'parent_unlinked' END;
        ELSIF v_child_op IS NULL
              AND EXISTS (SELECT 1 FROM public.agent_prompt_snapshots s
                           WHERE s.agent_id = v_child AND s.context_key <> p_group_folder) THEN
            -- A SHARED identity (it already runs in another group) that nobody
            -- has linked: whichever group's parent named it first would decide
            -- the operator of every group running it, and a container chooses
            -- its next identity through its own LEARNED.md. Record the lineage,
            -- link nothing; a shared identity is linked by a manual act.
            v_reason := 'shared_identity';
        ELSIF v_child_op IS NULL THEN
            -- The link body's own refusals (55000: 107's shared-signer
            -- fingerprint, single hop, one operator ever) refuse the LINK, not
            -- the registration. Their inputs include OPERATED_BY edges, which
            -- any application session can write, so letting one abort the
            -- call would let a container stop its group starting. The block
            -- rolls back only the body's own writes.
            BEGIN
                SELECT b.link_live INTO v_live
                  FROM public.epigraph_link_operator_body(
                           v_child, v_parent_op,
                           jsonb_build_object('source', 'epigraph_register_agent_identity',
                                              'inherited_from', v_parent,
                                              'group_folder', p_group_folder)) b;
                -- The body recorded the link (the child had none): that is
                -- the inheritance, live or not; `link_live` below says which.
                v_inherited := true;
                IF NOT COALESCE(v_live, false) THEN
                    v_reason := 'link_not_live';
                END IF;
            EXCEPTION WHEN SQLSTATE '55000' THEN
                v_reason := 'link_refused';
            END;
        ELSIF v_child_op = v_parent_op THEN
            -- Linked to the same operator already; a RETIRED link cannot
            -- write, which the host must hear about rather than "linked".
            v_reason := CASE WHEN EXISTS (SELECT 1 FROM public.operator_links l
                                           WHERE l.agent_id = v_child AND l.retired)
                             THEN 'child_link_retired'
                             ELSE 'already_linked' END;
        ELSE
            RAISE EXCEPTION 'AID07: agent % is linked to operator %, but its parent % is live-linked '
                            'to operator %; nothing was recorded', v_child, v_child_op, v_parent,
                            v_parent_op
                USING ERRCODE = 'AID07',
                      HINT = 'Re-pointing an agent to another operator is an out-of-band act.';
        END IF;
    END IF;
    v_child_op := public.epigraph_human_of(v_child, false);
    v_link_live := public.epigraph_human_of(v_child, true) IS NOT NULL;

    -- 5b (166). The parent's role attachments: every un-detached attachment
    -- of the parent that has not ended (live, or not yet started) is copied
    -- to the child over its window from now (or its own later start) to its
    -- own end, naming the row it came from: ONE ROW PER GAP the child's own
    -- un-detached rows for that role leave in that window, none where they
    -- cover it. So the child is attached for the whole of the parent's
    -- window (a short row of its own never ends its coverage early), a
    -- repeat registration finds nothing uncovered, and no copy overlaps a
    -- live row (the guard never aborts the registration). A parent row the
    -- child has ever inherited is not copied again (detached included: a
    -- detach is final, so a repeat registration naming the same parent never
    -- undoes an operator's detach). So a LEARNED.md edit or a model change
    -- does not detach an agent from its role. Each copy meets the table's
    -- guards and writes its own audit row. An attachment only ever refuses,
    -- so a copy never grants the child anything.
    -- A SHARED child (it already runs in another group folder: step 5's
    -- `shared_identity`) is copied ALIKE: an attachment only ever refuses,
    -- so skipping it would leave a linked, write-capable identity outside
    -- the role's restriction. The cost, accepted, is that the shared
    -- identity is dormant in every group it runs in while the role has no
    -- holder, so the audit row below FLAGS it (`role_attachments_shared =
    -- 'shared_identity'`) for the host to alert every group affected.
    -- 180: NEVER BACK ONTO ITS SOURCE. A parent row is not copied when the
    -- child is that row's own source: when its `inherited_from` chain
    -- (detached rows included: a detached source is exactly the case) reaches
    -- a row of the child. Copying would hand the earlier identity back the
    -- very attachment the operator may have detached from it. Withheld rows
    -- are counted in the audit row (`role_attachments_withheld`).
    -- 195: that is the only guard. A REVERT whose parent row does not come
    -- from the child (the host names the later identity as the earlier one's
    -- parent; "the parent succeeded the child" may be on record) is copied
    -- like any succession, so the reverted identity is held by the role's
    -- restriction exactly as its parent is. Whether the copy also GRANTS
    -- (179's attached mode) is the derivation's question: never to an
    -- identity the operator detached (the sticky rule there).
    IF v_parent IS NOT NULL THEN
        SELECT count(*) INTO v_withheld  -- 180
          FROM public.role_agents pr
         WHERE pr.agent_id = v_parent AND pr.detached_at IS NULL
           AND (pr.valid_to IS NULL OR pr.valid_to > now())
           AND NOT EXISTS (
                   SELECT 1 FROM public.role_agents c
                    WHERE c.agent_id = v_child AND c.inherited_from = pr.id)
           AND EXISTS (  -- 195: the chain guard alone
                   WITH RECURSIVE up (hop_id, hop_agent, hop_source) AS (
                       SELECT u.id, u.agent_id, u.inherited_from
                         FROM public.role_agents u WHERE u.id = pr.inherited_from
                       UNION
                       SELECT u.id, u.agent_id, u.inherited_from
                         FROM public.role_agents u JOIN up ON u.id = up.hop_source
                   )
                   SELECT 1 FROM up WHERE up.hop_agent = v_child);
        INSERT INTO public.role_agents (role, agent_id, valid_from, valid_to, reason,
                                        inherited_from)
        SELECT pr.role, v_child, lower(g.gap), upper(g.gap),
               'succession from ' || v_parent::text || ' in ' || p_group_folder, pr.id
          FROM public.role_agents pr
         CROSS JOIN LATERAL unnest(
                   tstzmultirange(tstzrange(GREATEST(now(), pr.valid_from), pr.valid_to))
                   - COALESCE((SELECT range_agg(tstzrange(c.valid_from, c.valid_to))
                                 FROM public.role_agents c
                                WHERE c.agent_id = v_child AND c.role = pr.role
                                  AND c.detached_at IS NULL),
                              '{}'::tstzmultirange)) AS g(gap)
         WHERE pr.agent_id = v_parent AND pr.detached_at IS NULL
           AND (pr.valid_to IS NULL OR pr.valid_to > now())
           AND NOT EXISTS (
                   SELECT 1 FROM public.role_agents c
                    WHERE c.agent_id = v_child AND c.inherited_from = pr.id)
           -- 180: never back onto its source (above); 195: the chain guard alone.
           AND NOT EXISTS (
                   WITH RECURSIVE up (hop_id, hop_agent, hop_source) AS (
                       SELECT u.id, u.agent_id, u.inherited_from
                         FROM public.role_agents u WHERE u.id = pr.inherited_from
                       UNION
                       SELECT u.id, u.agent_id, u.inherited_from
                         FROM public.role_agents u JOIN up ON u.id = up.hop_source
                   )
                   SELECT 1 FROM up WHERE up.hop_agent = v_child)
         ORDER BY pr.role, lower(g.gap);
        GET DIAGNOSTICS v_roles_new = ROW_COUNT;
        v_shared := v_roles_new > 0
                    AND EXISTS (SELECT 1 FROM public.agent_prompt_snapshots s
                                 WHERE s.agent_id = v_child
                                   AND s.context_key <> p_group_folder);
    END IF;

    -- 6. The audit row, when something new was recorded.
    IF v_created OR v_succ_rows > 0 OR v_snap_new OR v_key_new OR v_inherited
       OR v_roles_new > 0 OR v_group_set OR v_group_diff THEN  -- 388: or a group set or contradicted
        INSERT INTO public.security_events (event_type, agent_id, success, details)
        VALUES ('agent.identity_registered', v_child, true,
                jsonb_build_object('parent_agent_id', v_parent,
                                   'group_folder', p_group_folder,
                                   'model', p_model,
                                   'prompt_hash', p_prompt_hash,
                                   'operator_id', v_child_op,
                                   'snapshot_id', v_snapshot,
                                   'agent_created', v_created,
                                   'succession_created', v_succ_rows > 0,
                                   'snapshot_created', v_snap_new,
                                   'signing_key_registered', v_key_new,
                                   'inherited', v_inherited,
                                   'link_live', v_link_live,
                                   'inherit_reason', v_reason,
                                   'role_attachments_copied', v_roles_new,
                                   'role_attachments_shared',
                                   CASE WHEN v_shared THEN 'shared_identity' END,
                                   'role_attachments_withheld', v_withheld,  -- 180
                                   'group_id', COALESCE(v_prev_group, v_group),  -- 388: as stored
                                   'group_sent', v_group,  -- 388
                                   'group_recorded', v_group_set,  -- 388
                                   'group_mismatch', v_group_diff,  -- 388
                                   'recorded_by', session_user));
    END IF;

    -- 424: the frames an unreconciled document sent that differ from the
    -- stored ones (the stored frames were kept), unless this identity has
    -- already recorded these conflicts for this group folder.
    IF jsonb_array_length(v_conflicts) > 0
       AND NOT EXISTS (SELECT 1 FROM public.security_events e
                        WHERE e.agent_id = v_child
                          AND e.event_type = 'agent.identity_prompt_frame_conflict'
                          AND e.details ->> 'group_folder' IS NOT DISTINCT FROM p_group_folder
                          AND e.details -> 'files' @> v_conflicts) THEN
        INSERT INTO public.security_events (event_type, agent_id, success, details)
        VALUES ('agent.identity_prompt_frame_conflict', v_child, false,
                jsonb_build_object('snapshot_id', v_snapshot,
                                   'group_folder', p_group_folder,
                                   'files', v_conflicts,
                                   'recorded_by', session_user));
    END IF;

    RETURN QUERY
    SELECT v_child, v_created, v_succ_rows > 0, v_snapshot, v_snap_new, v_key_new,
           v_child_op, v_inherited, v_link_live, v_reason;
END $$;

-- ===================================================================
-- (d) THE READERS (388's bodies; the first two change their result shape)
-- ===================================================================
DROP FUNCTION public.epigraph_agent_prompt_history(uuid);
CREATE FUNCTION public.epigraph_agent_prompt_history(p_agent uuid)
RETURNS TABLE (agent_id uuid,
               relation text,
               depth integer,
               readable boolean,
               snapshot_id uuid,
               context_key text,
               model text,
               prompt_hash text,
               in_prompt jsonb,
               blob_refused text[],
               host_meta jsonb,
               first_seen timestamptz,
               last_seen timestamptz,
               part_names text[],
               part_hashes bytea[],
               part_contents bytea[])
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = public, pg_temp AS $$
#variable_conflict use_column
DECLARE
    v_principal uuid := public.epigraph_principal_id();
    v_admin     boolean;
    -- The lineage, breadth-first, once per direction: up the succession
    -- (ancestors) and down it (descendants), each with its own visited set.
    v_up_ids    uuid[] := ARRAY[p_agent];
    v_up_depths integer[] := ARRAY[0];
    v_dn_ids    uuid[] := ARRAY[p_agent];
    v_dn_depths integer[] := ARRAY[0];
    v_frontier  uuid[];
    v_next      uuid[];
    v_level     integer;
BEGIN
    IF p_agent IS NULL THEN
        RAISE EXCEPTION 'epigraph_agent_prompt_history: an agent is required'
            USING ERRCODE = '22004';
    END IF;
    v_admin := public.epigraph_bypass()
               OR (v_principal IS NOT NULL
                   AND CASE WHEN public.epigraph_admin_scopes_armed()
                            THEN public.epigraph_is_elevated()
                            ELSE public.epigraph_is_instance_admin(v_principal)
                       END);
    IF NOT v_admin
       AND (v_principal IS NULL
            OR public.epigraph_human_of(p_agent, false) IS DISTINCT FROM v_principal) THEN
        RAISE EXCEPTION 'AID06: the prompt history of agent % is readable by its operator and by '
                        'admins only', p_agent
            USING ERRCODE = 'AID06';
    END IF;

    -- The walk. In each direction every lineage member is expanded ONCE (a
    -- visited set), one level at a time, so its depth there is its shortest
    -- distance; a member reached both ways keeps the nearer depth (an
    -- ancestor on a tie). Edges are taken without their group: an identity
    -- shared by G groups is one hop, not G. The work is linear in the
    -- succession rows reached, where a walk over PATHS is exponential in the
    -- depth (G^k rows at depth k). The depth stays bounded at 64 each way.
    v_frontier := ARRAY[p_agent];
    v_level := 0;
    WHILE cardinality(v_frontier) > 0 AND v_level < 64 LOOP
        v_level := v_level + 1;
        SELECT COALESCE(array_agg(DISTINCT s.parent_agent_id), '{}'::uuid[]) INTO v_next
          FROM public.agent_succession s
         WHERE s.child_agent_id = ANY (v_frontier)
           AND s.parent_agent_id <> ALL (v_up_ids);
        v_up_ids := v_up_ids || v_next;
        v_up_depths := v_up_depths || array_fill(-v_level, ARRAY[cardinality(v_next)]);
        v_frontier := v_next;
    END LOOP;
    v_frontier := ARRAY[p_agent];
    v_level := 0;
    WHILE cardinality(v_frontier) > 0 AND v_level < 64 LOOP
        v_level := v_level + 1;
        SELECT COALESCE(array_agg(DISTINCT s.child_agent_id), '{}'::uuid[]) INTO v_next
          FROM public.agent_succession s
         WHERE s.parent_agent_id = ANY (v_frontier)
           AND s.child_agent_id <> ALL (v_dn_ids);
        v_dn_ids := v_dn_ids || v_next;
        v_dn_depths := v_dn_depths || array_fill(v_level, ARRAY[cardinality(v_next)]);
        v_frontier := v_next;
    END LOOP;

    RETURN QUERY
    WITH
    lineage AS (
        SELECT DISTINCT ON (l.id) l.id, l.depth
          FROM (SELECT u.id, u.depth FROM unnest(v_up_ids, v_up_depths) AS u(id, depth)
                UNION ALL
                SELECT d.id, d.depth FROM unnest(v_dn_ids, v_dn_depths) AS d(id, depth)) l
         ORDER BY l.id, abs(l.depth), l.depth
    ),
    gated AS (
        SELECT l.id, l.depth,
               COALESCE(l.id = p_agent OR v_admin
                        OR public.epigraph_human_of(l.id, false) = v_principal,
                        false) AS ok
          FROM lineage l
    )
    SELECT g.id,
           CASE WHEN g.depth = 0 THEN 'self'
                WHEN g.depth < 0 THEN 'ancestor'
                ELSE 'descendant' END,
           g.depth,
           g.ok,
           s.id, s.context_key, s.model, s.prompt_hash, s.in_prompt, s.blob_refused,
           s.host_meta, s.first_seen, s.last_seen,
           -- 459: the parts, three aligned arrays in name order; NULL with
           -- no snapshot, empty for a snapshot with no stored part.
           CASE WHEN s.id IS NOT NULL THEN COALESCE(pt.names, '{}'::text[]) END,
           CASE WHEN s.id IS NOT NULL THEN COALESCE(pt.hashes, '{}'::bytea[]) END,
           CASE WHEN s.id IS NOT NULL THEN COALESCE(pt.contents, '{}'::bytea[]) END
      FROM gated g
      LEFT JOIN public.agent_prompt_snapshots s ON g.ok AND s.agent_id = g.id
                                                -- 388: a non-admin reads a snapshot of a
                                                -- group it writes, never one with no group.
                                                AND (v_admin
                                                     OR public.epigraph_operator_writes_group(
                                                            v_principal, s.group_id))
      LEFT JOIN LATERAL (
               SELECT array_agg(sp.part_name ORDER BY sp.part_name COLLATE "C") AS names,
                      array_agg(sp.blob_hash ORDER BY sp.part_name COLLATE "C") AS hashes,
                      array_agg(b.content ORDER BY sp.part_name COLLATE "C") AS contents
                 FROM public.agent_prompt_snapshot_parts sp
                 LEFT JOIN public.agent_prompt_blobs b ON b.blob_hash = sp.blob_hash
                WHERE sp.snapshot_id = s.id) pt ON true
     ORDER BY g.depth, s.first_seen, s.id;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_agent_prompt_history(uuid) FROM PUBLIC;

DROP FUNCTION public.epigraph_agent_prompt_history_meta(
    uuid, integer, uuid, timestamptz, uuid, integer);
CREATE FUNCTION public.epigraph_agent_prompt_history_meta(
    p_agent uuid,
    p_after_depth integer,
    p_after_agent uuid,
    p_after_first_seen timestamptz,
    p_after_snapshot uuid,
    p_limit integer)
RETURNS TABLE (agent_id uuid,
               relation text,
               depth integer,
               readable boolean,
               snapshot_id uuid,
               group_folder text,
               model text,
               prompt_hash text,
               in_prompt jsonb,
               blob_refused text[],
               runner_version text,
               host_sha text,
               first_seen timestamptz,
               last_seen timestamptz,
               identity_md_hash bytea,
               global_claude_md_hash bytea,
               group_claude_md_hash bytea,
               learned_md_hash bytea,
               lineage_min_depth integer,
               lineage_max_depth integer,
               context_key text,
               host_meta jsonb,
               parts jsonb)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE
    v_principal uuid := public.epigraph_principal_id();
    v_admin     boolean;
    v_limit     integer;
    v_up_ids    uuid[] := ARRAY[p_agent];
    v_up_depths integer[] := ARRAY[0];
    v_dn_ids    uuid[] := ARRAY[p_agent];
    v_dn_depths integer[] := ARRAY[0];
    v_frontier  uuid[];
    v_next      uuid[];
    v_level     integer;
BEGIN
    IF p_agent IS NULL THEN
        RAISE EXCEPTION 'epigraph_agent_prompt_history_meta: an agent is required'
            USING ERRCODE = '22004';
    END IF;
    IF (p_after_depth IS NULL) <> (p_after_agent IS NULL) THEN
        RAISE EXCEPTION 'epigraph_agent_prompt_history_meta: a page position names both a '
                        'depth and an agent, or neither'
            USING ERRCODE = '22023';
    END IF;
    v_limit := CASE WHEN p_limit IS NULL OR p_limit < 1 THEN 100
                    ELSE LEAST(p_limit, 1000) END;
    v_admin := public.epigraph_bypass()
               OR (v_principal IS NOT NULL
                   AND CASE WHEN public.epigraph_admin_scopes_armed()
                            THEN public.epigraph_is_elevated()
                            ELSE public.epigraph_is_instance_admin(v_principal)
                       END);
    IF NOT v_admin
       AND (v_principal IS NULL
            OR public.epigraph_human_of(p_agent, false) IS DISTINCT FROM v_principal) THEN
        RAISE EXCEPTION 'AID06: the prompt history of agent % is readable by its operator and by '
                        'admins only', p_agent
            USING ERRCODE = 'AID06';
    END IF;

    -- 161's walk, unchanged but for qualification.
    v_frontier := ARRAY[p_agent];
    v_level := 0;
    WHILE pg_catalog.cardinality(v_frontier) > 0 AND v_level < 64 LOOP
        v_level := v_level + 1;
        SELECT COALESCE(pg_catalog.array_agg(DISTINCT s.parent_agent_id), '{}'::uuid[])
          INTO v_next
          FROM public.agent_succession s
         WHERE s.child_agent_id = ANY (v_frontier)
           AND s.parent_agent_id <> ALL (v_up_ids);
        v_up_ids := v_up_ids || v_next;
        v_up_depths := v_up_depths
                       || pg_catalog.array_fill(-v_level, ARRAY[pg_catalog.cardinality(v_next)]);
        v_frontier := v_next;
    END LOOP;
    v_frontier := ARRAY[p_agent];
    v_level := 0;
    WHILE pg_catalog.cardinality(v_frontier) > 0 AND v_level < 64 LOOP
        v_level := v_level + 1;
        SELECT COALESCE(pg_catalog.array_agg(DISTINCT s.child_agent_id), '{}'::uuid[])
          INTO v_next
          FROM public.agent_succession s
         WHERE s.parent_agent_id = ANY (v_frontier)
           AND s.child_agent_id <> ALL (v_dn_ids);
        v_dn_ids := v_dn_ids || v_next;
        v_dn_depths := v_dn_depths
                       || pg_catalog.array_fill(v_level, ARRAY[pg_catalog.cardinality(v_next)]);
        v_frontier := v_next;
    END LOOP;

    RETURN QUERY
    WITH
    walk AS (
        SELECT DISTINCT ON (l.id) l.id, l.depth
          FROM (SELECT u.id, u.depth
                  FROM ROWS FROM (pg_catalog.unnest(v_up_ids),
                                  pg_catalog.unnest(v_up_depths)) AS u(id, depth)
                UNION ALL
                SELECT d.id, d.depth
                  FROM ROWS FROM (pg_catalog.unnest(v_dn_ids),
                                  pg_catalog.unnest(v_dn_depths)) AS d(id, depth)) l
         ORDER BY l.id, pg_catalog.abs(l.depth), l.depth
    ),
    extent AS (
        SELECT pg_catalog.min(w.depth) AS lo, pg_catalog.max(w.depth) AS hi FROM walk w
    ),
    admitted AS (
        SELECT w.id, w.depth,
               COALESCE(w.id = p_agent OR v_admin
                        OR public.epigraph_human_of(w.id, false) = v_principal,
                        false) AS ok
          FROM walk w
    ),
    cand AS (
        SELECT a.id, a.depth, a.ok, s.id AS sid, s.context_key, s.model, s.prompt_hash,
               s.in_prompt, s.blob_refused, s.host_meta, s.first_seen, s.last_seen,
               COALESCE(s.first_seen, '-infinity'::timestamptz) AS k_seen,
               COALESCE(s.id, '00000000-0000-0000-0000-000000000000'::uuid) AS k_snap
          FROM admitted a
          LEFT JOIN public.agent_prompt_snapshots s
                 ON a.ok AND s.agent_id = a.id
                    -- 388: a non-admin lists a snapshot of a group it writes, never
                    -- one with no group (its folder name is not listed either).
                    AND (v_admin
                         OR public.epigraph_operator_writes_group(v_principal, s.group_id))
    ),
    -- 459: the page first, so parts are read for its rows only.
    page AS (
        SELECT c.*
          FROM cand c
         WHERE p_after_depth IS NULL
            OR (pg_catalog.abs(c.depth), c.depth, c.id, c.k_seen, c.k_snap)
               > (pg_catalog.abs(p_after_depth), p_after_depth, p_after_agent,
                  COALESCE(p_after_first_seen, '-infinity'::timestamptz),
                  COALESCE(p_after_snapshot, '00000000-0000-0000-0000-000000000000'::uuid))
         ORDER BY pg_catalog.abs(c.depth), c.depth, c.id, c.k_seen, c.k_snap
         LIMIT v_limit
    )
    SELECT c.id,
           CASE WHEN c.depth = 0 THEN 'self'
                WHEN c.depth < 0 THEN 'ancestor'
                ELSE 'descendant' END,
           c.depth,
           c.ok,
           -- 459: 268's columns, derived, for a binary built before 459.
           c.sid, c.context_key, c.model, c.prompt_hash, c.in_prompt, c.blob_refused,
           c.host_meta ->> 'runner_version', c.host_meta ->> 'host_sha',
           c.first_seen, c.last_seen,
           pg_catalog.decode(pt.parts ->> 'identity_md', 'hex'),
           pg_catalog.decode(pt.parts ->> 'global_claude_md', 'hex'),
           pg_catalog.decode(pt.parts ->> 'group_claude_md', 'hex'),
           pg_catalog.decode(pt.parts ->> 'learned_md', 'hex'),
           e.lo, e.hi,
           -- 459: the neutral columns.
           c.context_key, c.host_meta,
           CASE WHEN c.sid IS NOT NULL THEN COALESCE(pt.parts, '{}'::jsonb) END
      FROM page c
     CROSS JOIN extent e
      LEFT JOIN LATERAL (
               SELECT pg_catalog.jsonb_object_agg(
                          sp.part_name, pg_catalog.encode(sp.blob_hash, 'hex')) AS parts
                 FROM public.agent_prompt_snapshot_parts sp
                WHERE sp.snapshot_id = c.sid) pt ON true
     ORDER BY pg_catalog.abs(c.depth), c.depth, c.id, c.k_seen, c.k_snap;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_agent_prompt_history_meta(
    uuid, integer, uuid, timestamptz, uuid, integer) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.epigraph_agent_prompt_history_blob(
    p_agent uuid,
    p_blob_hash bytea)
RETURNS TABLE (content bytea)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE
    v_principal uuid := public.epigraph_principal_id();
    v_admin     boolean;
    v_up_ids    uuid[] := ARRAY[p_agent];
    v_dn_ids    uuid[] := ARRAY[p_agent];
    v_frontier  uuid[];
    v_next      uuid[];
    v_level     integer;
    v_named     boolean;
BEGIN
    IF p_agent IS NULL THEN
        RAISE EXCEPTION 'epigraph_agent_prompt_history_blob: an agent is required'
            USING ERRCODE = '22004';
    END IF;
    IF p_blob_hash IS NULL THEN
        RAISE EXCEPTION 'epigraph_agent_prompt_history_blob: a file key is required'
            USING ERRCODE = '22004';
    END IF;
    v_admin := public.epigraph_bypass()
               OR (v_principal IS NOT NULL
                   AND CASE WHEN public.epigraph_admin_scopes_armed()
                            THEN public.epigraph_is_elevated()
                            ELSE public.epigraph_is_instance_admin(v_principal)
                       END);
    IF NOT v_admin
       AND (v_principal IS NULL
            OR public.epigraph_human_of(p_agent, false) IS DISTINCT FROM v_principal) THEN
        RAISE EXCEPTION 'AID06: the prompt history of agent % is readable by its operator and by '
                        'admins only', p_agent
            USING ERRCODE = 'AID06';
    END IF;

    -- 161's walk, its members only (a depth decides nothing here).
    v_frontier := ARRAY[p_agent];
    v_level := 0;
    WHILE pg_catalog.cardinality(v_frontier) > 0 AND v_level < 64 LOOP
        v_level := v_level + 1;
        SELECT COALESCE(pg_catalog.array_agg(DISTINCT s.parent_agent_id), '{}'::uuid[])
          INTO v_next
          FROM public.agent_succession s
         WHERE s.child_agent_id = ANY (v_frontier)
           AND s.parent_agent_id <> ALL (v_up_ids);
        v_up_ids := v_up_ids || v_next;
        v_frontier := v_next;
    END LOOP;
    v_frontier := ARRAY[p_agent];
    v_level := 0;
    WHILE pg_catalog.cardinality(v_frontier) > 0 AND v_level < 64 LOOP
        v_level := v_level + 1;
        SELECT COALESCE(pg_catalog.array_agg(DISTINCT s.child_agent_id), '{}'::uuid[])
          INTO v_next
          FROM public.agent_succession s
         WHERE s.parent_agent_id = ANY (v_frontier)
           AND s.child_agent_id <> ALL (v_dn_ids);
        v_dn_ids := v_dn_ids || v_next;
        v_frontier := v_next;
    END LOOP;

    -- Does a snapshot of a READABLE member name the key? Snapshot keys only:
    -- no blob is read here.
    WITH
    walk AS (
        SELECT DISTINCT u.id
          FROM pg_catalog.unnest(v_up_ids || v_dn_ids) AS u(id)
    ),
    admitted AS (
        SELECT w.id,
               COALESCE(w.id = p_agent OR v_admin
                        OR public.epigraph_human_of(w.id, false) = v_principal,
                        false) AS ok
          FROM walk w
    )
    SELECT EXISTS (
        SELECT 1
          FROM admitted a
          JOIN public.agent_prompt_snapshots s ON s.agent_id = a.id
          JOIN public.agent_prompt_snapshot_parts sp ON sp.snapshot_id = s.id  -- 459
         WHERE a.ok
           -- 388: as the listing: a non-admin reads through a snapshot of a group
           -- it writes, never one with no group.
           AND (v_admin OR public.epigraph_operator_writes_group(v_principal, s.group_id))
           AND sp.blob_hash = p_blob_hash)  -- 459
      INTO v_named;
    IF NOT v_named THEN
        RETURN;
    END IF;

    -- The one blob, by its primary key.
    RETURN QUERY
    SELECT b.content
      FROM public.agent_prompt_blobs b
     WHERE b.blob_hash = p_blob_hash;
END $$;

-- ===================================================================
-- (e) THE FOLDER READERS (delta: the renamed column, nothing else)
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_role_derived_memberships(
    p_agent uuid, p_at timestamptz)
RETURNS TABLE (group_id uuid, role text)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = public, pg_temp AS $$
    WITH candidates (human, via_agent) AS (
        SELECT p_agent, false
        UNION ALL
        SELECT o.operator_id, true FROM public.epigraph_operator_actor(p_agent) o
        UNION ALL
        SELECT a.h, true FROM public.epigraph_allowlisted_operator(p_agent) AS a(h)
         WHERE a.h IS NOT NULL
    )
    SELECT DISTINCT b.group_id, b.member_role
      FROM public.group_role_bindings b
      JOIN public.groups g ON g.id = b.group_id AND g.status = 'active'
      JOIN candidates c
        ON (NOT c.via_agent
            OR b.include_agents
            -- 179: the attached mode admits an agent ATTACHED to the bound
            -- role (166), live at `p_at`. 249: a row counts from when it was
            -- recorded and a detach from when it was made, so an answer for
            -- an instant before either is not changed by it (below).
            -- An operator's own attachment (no `inherited_from`) counts as
            -- is. A succession COPY counts only when the agent runs in ONE
            -- group folder, and that folder is one the identity the operator
            -- attached (the root of the copy chain) runs in: a shared
            -- successor, a successor in another folder and a copy of their
            -- copies admit nothing (section 1). Every row of the copy
            -- chain, the root included, must be live at `p_at`: a detach
            -- anywhere above a copy revokes it. 195: and a detach CUTS OFF the
            -- lineage below it: no copy counts for an agent that holds a
            -- detached row for the role, or that descends from one along
            -- `agent_succession` through agents with no live row made by
            -- name, nor through a copy held by such an agent.
            OR (b.attached_agents
                AND EXISTS (SELECT 1 FROM public.role_agents ra
                             WHERE ra.agent_id = p_agent AND ra.role = b.role
                               -- 249: recorded by `p_at` and not detached at
                               -- `p_at`. An instant at or after this
                               -- transaction's start (`now()`) is the present:
                               -- every row and detach this snapshot sees
                               -- counts, so a live gate is never behind a
                               -- detach another session already committed.
                               AND (ra.created_at <= p_at OR p_at >= now())
                               AND (ra.detached_at IS NULL
                                    OR (p_at < ra.detached_at AND p_at < now()))
                               AND ra.valid_from <= p_at
                               AND (ra.valid_to IS NULL OR p_at < ra.valid_to)
                               AND (ra.inherited_from IS NULL
                                    OR EXISTS (
                                        -- Every hop must be live at `p_at`
                                        -- (not detached, inside its window),
                                        -- the root included: a dead hop ends
                                        -- the walk before the root, and a
                                        -- walk that reaches no root admits
                                        -- nothing. 249: a hop's detach counts
                                        -- from when it was made (a hop is
                                        -- always recorded before the copy
                                        -- that names it).
                                        WITH RECURSIVE chain (id, agent_id, inherited_from) AS (
                                            SELECT hop.id, hop.agent_id, hop.inherited_from
                                              FROM public.role_agents hop
                                             WHERE hop.id = ra.inherited_from
                                               AND (hop.detached_at IS NULL
                                                    OR (p_at < hop.detached_at
                                                        AND p_at < now()))
                                               AND hop.valid_from <= p_at
                                               AND (hop.valid_to IS NULL OR p_at < hop.valid_to)
                                            UNION
                                            SELECT hop.id, hop.agent_id, hop.inherited_from
                                              FROM public.role_agents hop
                                              JOIN chain ch ON hop.id = ch.inherited_from
                                             WHERE (hop.detached_at IS NULL
                                                    OR (p_at < hop.detached_at
                                                        AND p_at < now()))
                                               AND hop.valid_from <= p_at
                                               AND (hop.valid_to IS NULL OR p_at < hop.valid_to)
                                        ),
                                        -- 195: the agents this copy's answer
                                        -- rests on: the agent asked about and
                                        -- the agent of every COPY on the chain
                                        -- (a row made by name is never judged).
                                        judged (agent_id) AS (
                                            SELECT ra.agent_id
                                            UNION
                                            SELECT ch.agent_id FROM chain ch
                                             WHERE ch.inherited_from IS NOT NULL
                                        ),
                                        -- 195: and what they descend from:
                                        -- up `agent_succession` (every
                                        -- recorded parent, a revert's
                                        -- included), through parents that hold
                                        -- no live row made by name at `p_at`.
                                        -- An agent the operator attached by
                                        -- name ends the walk. 249: only the
                                        -- successions attested by `p_at`, and
                                        -- a row made by name ends it from when
                                        -- it was recorded until its detach.
                                        lineage (agent_id) AS (
                                            SELECT j.agent_id FROM judged j
                                            UNION
                                            SELECT s.parent_agent_id
                                              FROM lineage l
                                              JOIN public.agent_succession s
                                                ON s.child_agent_id = l.agent_id
                                             WHERE (s.attested_at <= p_at
                                                    OR p_at >= now())
                                               AND NOT EXISTS (
                                                       SELECT 1 FROM public.role_agents dr
                                                        WHERE dr.agent_id = s.parent_agent_id
                                                          AND dr.role = ra.role
                                                          AND dr.inherited_from IS NULL
                                                          AND (dr.created_at <= p_at
                                                               OR p_at >= now())
                                                          AND (dr.detached_at IS NULL
                                                               OR (p_at < dr.detached_at
                                                                   AND p_at < now()))
                                                          AND dr.valid_from <= p_at
                                                          AND (dr.valid_to IS NULL
                                                               OR p_at < dr.valid_to))
                                        ),
                                        folders AS (
                                            SELECT DISTINCT s.context_key
                                              FROM public.agent_prompt_snapshots s
                                             WHERE s.agent_id = p_agent
                                        )
                                        SELECT 1
                                          FROM chain root
                                          JOIN public.agent_prompt_snapshots rs
                                            ON rs.agent_id = root.agent_id
                                         WHERE root.inherited_from IS NULL
                                           AND (SELECT count(*) FROM folders) = 1
                                           AND rs.context_key IN (SELECT f.context_key
                                                                     FROM folders f)
                                           -- 195: a detach is sticky and cuts
                                           -- off the lineage: no agent judged
                                           -- or reached holds a detached row
                                           -- for the role. 249: one detached by
                                           -- `p_at`; from then on, at every
                                           -- later instant, as 195 has it.
                                           AND NOT EXISTS (
                                                   SELECT 1
                                                     FROM lineage l
                                                     JOIN public.role_agents dd
                                                       ON dd.agent_id = l.agent_id
                                                    WHERE dd.role = ra.role
                                                      AND dd.detached_at IS NOT NULL
                                                      AND (dd.detached_at <= p_at
                                                           OR p_at >= now())))))))
     WHERE p_agent IS NOT NULL AND p_at IS NOT NULL
       AND b.created_at <= p_at AND (b.revoked_at IS NULL OR p_at < b.revoked_at)
       AND public.epigraph_live_role_assignment(c.human, b.role, p_at) IS NOT NULL
$$;

CREATE OR REPLACE FUNCTION public.epigraph_role_agents_follow_lineage()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public, pg_temp AS $$
DECLARE
    -- 195: the walk, one level of `agent_succession` at a time from
    -- NEW.agent_id (breadth first; each identity is reached once, at its
    -- shortest distance, so a revert's cycle ends the walk).
    v_window  tstzmultirange := tstzmultirange(tstzrange(NEW.valid_from, NEW.valid_to));
    v_seen    uuid[] := ARRAY[NEW.agent_id];
    v_level   uuid[] := ARRAY[NEW.agent_id];
    v_next    uuid[];
    -- 195: identities that hold a detached row for the role, or were reached
    -- through one (the predecessor rule below prefers them: fail closed).
    v_dead    uuid[] := '{}';
    v_agent   uuid;
    v_pred    uuid;
    v_gap     tstzmultirange;
    v_cover   tstzmultirange;
    v_piece   record;
    -- 195: the copies to write, in walk order (a copy's source row is always
    -- written before it, or already exists).
    c_id      uuid[] := '{}';
    c_agent   uuid[] := '{}';
    c_from    timestamptz[] := '{}';
    c_to      timestamptz[] := '{}';
    c_src     uuid[] := '{}';
BEGIN
    LOOP
        SELECT array_agg(DISTINCT s.child_agent_id ORDER BY s.child_agent_id) INTO v_next
          FROM public.agent_succession s
         WHERE s.parent_agent_id = ANY (v_level)
           AND s.child_agent_id <> ALL (v_seen);
        EXIT WHEN v_next IS NULL;
        FOREACH v_agent IN ARRAY v_next LOOP
            -- 195: the PREDECESSOR the copy chains through: a parent on the
            -- level above (already walked). With several, one that holds a
            -- detached row or was reached through one comes first (fail
            -- closed), then the lowest id. One `inherited_from` chain names
            -- one path: a successor with a second parent on the same level is
            -- judged through the first by this rule only.
            SELECT s.parent_agent_id INTO v_pred
              FROM public.agent_succession s
             WHERE s.child_agent_id = v_agent AND s.parent_agent_id = ANY (v_level)
             ORDER BY (s.parent_agent_id = ANY (v_dead)) DESC, s.parent_agent_id
             LIMIT 1;
            -- 166: one copy per GAP the successor's own un-detached rows leave
            -- in the window (none where they cover it), a detached successor
            -- included (its copy restricts).
            v_gap := v_window
                     - COALESCE((SELECT range_agg(tstzrange(c.valid_from, c.valid_to))
                                   FROM public.role_agents c
                                  WHERE c.agent_id = v_agent AND c.role = NEW.role
                                    AND c.detached_at IS NULL),
                                '{}'::tstzmultirange);
            -- 195: each gap is split by the predecessor's rows over the
            -- window, and each piece names the row covering it: NEW itself
            -- for the attached identity; otherwise the predecessor's own
            -- un-detached rows and the copies this walk writes for it, which
            -- together cover the whole window (it was walked, every gap of it
            -- filled).
            v_cover := '{}'::tstzmultirange;
            FOR v_piece IN
                WITH src (id, span) AS (
                    SELECT NEW.id, tstzrange(NEW.valid_from, NEW.valid_to)
                     WHERE v_pred = NEW.agent_id
                    UNION ALL
                    SELECT r.id, tstzrange(r.valid_from, r.valid_to)
                      FROM public.role_agents r
                     WHERE v_pred <> NEW.agent_id
                       AND r.agent_id = v_pred AND r.role = NEW.role
                       AND r.detached_at IS NULL
                    UNION ALL
                    SELECT p.id, tstzrange(p.vf, p.vt)
                      FROM unnest(c_id, c_agent, c_from, c_to) AS p(id, ag, vf, vt)
                     WHERE p.ag = v_pred
                )
                SELECT g.gap * s.span AS span, s.id AS src
                  FROM unnest(v_gap) AS g(gap)
                  JOIN src s ON g.gap && s.span
                 ORDER BY lower(g.gap * s.span)
            LOOP
                c_id    := c_id || gen_random_uuid();
                c_agent := c_agent || v_agent;
                c_from  := c_from || lower(v_piece.span);
                c_to    := c_to || upper(v_piece.span);
                c_src   := c_src || v_piece.src;
                v_cover := v_cover + tstzmultirange(v_piece.span);
            END LOOP;
            IF v_cover <> v_gap THEN
                -- Unreachable: the predecessor's rows cover the window. A copy
                -- is never written without its source row (nor left out).
                RAISE EXCEPTION '195: the lineage follow of attachment % found no row of % '
                                'covering % of %''s gap; nothing was attached',
                                NEW.id, v_pred, v_gap - v_cover, v_agent
                    USING ERRCODE = 'XX000';
            END IF;
            IF v_pred = ANY (v_dead)
               OR EXISTS (SELECT 1 FROM public.role_agents dd
                           WHERE dd.agent_id = v_agent AND dd.role = NEW.role
                             AND dd.detached_at IS NOT NULL) THEN
                v_dead := v_dead || v_agent;
            END IF;
        END LOOP;
        v_seen := v_seen || v_next;
        v_level := v_next;
    END LOOP;

    IF cardinality(c_id) = 0 THEN
        RETURN NULL;
    END IF;
    -- One statement: the copies, in walk order (each source row precedes the
    -- copies naming it, so the insert guard sees it), then one flag event per
    -- SHARED successor that received one, read from the copies actually
    -- written. The copies' own firings walk lineages this walk already
    -- covered and write (and flag) nothing. 195: 166's skip of a successor
    -- that "inherited this row before" is gone. A row inserted in this
    -- statement has no earlier copies, so the skip only ever fired for a hand
    -- INSERT that named an earlier row of the same statement, and it then
    -- left that successor's other gaps uncovered (unrestricted).
    WITH copied AS (
        INSERT INTO public.role_agents (id, role, agent_id, valid_from, valid_to, reason,
                                        inherited_from)
        SELECT u.id, NEW.role, u.agent_id, u.vf, u.vt,
               'lineage of ' || NEW.agent_id::text || ' (attachment ' || NEW.id::text || ')',
               u.src
          FROM unnest(c_id, c_agent, c_from, c_to, c_src)
               WITH ORDINALITY AS u(id, agent_id, vf, vt, src, ord)
         ORDER BY u.ord
        RETURNING role_agents.agent_id, role_agents.id
    )
    INSERT INTO public.security_events (event_type, agent_id, success, details)
    SELECT 'platform.role_agent_copied_shared', c.agent_id, true,
           jsonb_build_object('attachment_id', NEW.id, 'role', NEW.role,
                              'from_agent', NEW.agent_id, 'reason', 'shared_identity',
                              'copies', jsonb_agg(c.id ORDER BY c.id))
      FROM copied c
     WHERE (SELECT count(DISTINCT s.context_key) FROM public.agent_prompt_snapshots s
             WHERE s.agent_id = c.agent_id) > 1
     GROUP BY c.agent_id
     ORDER BY c.agent_id;
    RETURN NULL;
END $$;

CREATE OR REPLACE FUNCTION public.epigraph_record_legacy_succession(
    p_child        uuid,
    p_parent       uuid,
    p_group_folder text,
    p_reason       text)
RETURNS TABLE (recorded boolean, snapshot_id uuid, operator_id uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = public, pg_temp AS $$
#variable_conflict use_column
DECLARE
    v_snapshot   uuid;
    v_prev       uuid;
    v_parentless boolean;
    v_child_op   uuid;
    v_parent_op  uuid;
    v_child_at   timestamptz;
    v_parent_at  timestamptz;
BEGIN
    IF NOT (public.epigraph_bypass()
            OR EXISTS (SELECT 1 FROM pg_catalog.pg_roles r
                        WHERE r.rolname = session_user AND r.rolsuper)) THEN
        RAISE EXCEPTION 'epigraph_record_legacy_succession: only a maintenance session records '
                        'a succession after the fact'
            USING ERRCODE = '42501';
    END IF;
    IF p_child IS NULL OR p_parent IS NULL OR p_group_folder IS NULL
       OR btrim(p_group_folder) = '' OR p_reason IS NULL OR btrim(p_reason) = '' THEN
        RAISE EXCEPTION 'epigraph_record_legacy_succession: a child, a parent, a group folder '
                        'and a reason are required'
            USING ERRCODE = '22004';
    END IF;
    IF length(p_group_folder) > 255 OR length(p_reason) > 1000 THEN
        RAISE EXCEPTION 'epigraph_record_legacy_succession: the group folder is at most 255 '
                        'characters and the reason at most 1000'
            USING ERRCODE = '22023';
    END IF;
    IF p_child = p_parent THEN
        RAISE EXCEPTION 'AID10: the child % is its own parent; nothing was recorded', p_child
            USING ERRCODE = 'AID10';
    END IF;

    -- Every link write and every registration, one at a time (107 section 10).
    PERFORM pg_advisory_xact_lock(hashtext('epigraph.operator_links'));

    SELECT a.created_at INTO v_child_at FROM public.agents a WHERE a.id = p_child;
    SELECT a.created_at INTO v_parent_at FROM public.agents a WHERE a.id = p_parent;
    IF v_child_at IS NULL OR v_parent_at IS NULL THEN
        RAISE EXCEPTION 'AID10: agent % or % does not exist; nothing was recorded',
                        p_child, p_parent
            USING ERRCODE = 'AID10';
    END IF;

    -- The child: host-registered in this group, parentless there. The folder
    -- is checked FIRST, before the repeat below, so a (child, parent) pair
    -- named for a folder the child never ran in, or ran in with a parent, is
    -- refused rather than reported as a harmless repeat.
    SELECT s.id INTO v_snapshot
      FROM public.agent_prompt_snapshots s
     WHERE s.agent_id = p_child AND s.context_key = p_group_folder
     ORDER BY s.first_seen, s.id
     LIMIT 1;
    IF v_snapshot IS NULL THEN
        RAISE EXCEPTION 'AID10: agent % was never registered in group %; nothing was recorded',
                        p_child, p_group_folder
            USING ERRCODE = 'AID10';
    END IF;
    v_parentless := EXISTS (SELECT 1 FROM public.security_events e
                             WHERE e.event_type = 'agent.identity_registered'
                               AND e.agent_id = p_child
                               AND e.details ->> 'group_folder' = p_group_folder
                               AND e.details ->> 'parent_agent_id' IS NULL);

    -- The same (child, parent) already on record, in ANY group folder, named
    -- for a folder where the child also registered parentless: one row per
    -- pair is enough (a shared identity runs in several folders), so this is
    -- a repeat and writes nothing. Before the refusal below, which would
    -- otherwise read the existing row as "already has a recorded parent".
    IF v_parentless THEN
        SELECT s.snapshot_id INTO v_prev
          FROM public.agent_succession s
         WHERE s.child_agent_id = p_child AND s.parent_agent_id = p_parent
         ORDER BY s.attested_at, s.group_folder
         LIMIT 1;
        IF FOUND THEN
            RETURN QUERY SELECT false, v_prev, public.epigraph_human_of(p_child, false);
            RETURN;
        END IF;
    END IF;

    IF EXISTS (SELECT 1 FROM public.agent_succession s WHERE s.child_agent_id = p_child)
       OR EXISTS (SELECT 1 FROM public.agents a
                   WHERE a.id = p_child AND a.parent_agent_id IS NOT NULL) THEN
        RAISE EXCEPTION 'AID10: agent % already has a recorded parent; nothing was recorded',
                        p_child
            USING ERRCODE = 'AID10';
    END IF;
    IF NOT v_parentless THEN
        RAISE EXCEPTION 'AID10: no parentless registration of agent % in group % is on record; '
                        'nothing was recorded', p_child, p_group_folder
            USING ERRCODE = 'AID10';
    END IF;

    -- The parent: a legacy fleet identity that preceded the child.
    IF NOT public.epigraph_is_legacy_fleet_parent(p_parent)
       OR public.epigraph_is_human_operator(p_parent) THEN
        RAISE EXCEPTION 'AID10: agent % is not a legacy fleet parent (agent_type human, a '
                        'live operator link, an identity-legacy key, and no human marker); '
                        'nothing was recorded', p_parent
            USING ERRCODE = 'AID10';
    END IF;
    IF v_parent_at > v_child_at THEN
        RAISE EXCEPTION 'AID10: agent % was created after agent %, so it did not precede it; '
                        'nothing was recorded', p_parent, p_child
            USING ERRCODE = 'AID10';
    END IF;

    -- One operator for both.
    v_child_op := public.epigraph_human_of(p_child, true);
    v_parent_op := public.epigraph_human_of(p_parent, true);
    IF v_child_op IS NULL THEN
        RAISE EXCEPTION 'AID10: agent % has no live operator link; link it first; nothing was '
                        'recorded', p_child
            USING ERRCODE = 'AID10';
    END IF;
    IF v_parent_op IS DISTINCT FROM v_child_op THEN
        RAISE EXCEPTION 'AID10: agent % is linked to operator % but its parent % to %; nothing '
                        'was recorded', p_child, v_child_op, p_parent,
                        COALESCE(v_parent_op::text, '(none)')
            USING ERRCODE = 'AID10';
    END IF;

    -- A role attachment the registration would have copied: not here.
    IF EXISTS (SELECT 1 FROM public.role_agents r
                WHERE r.agent_id = p_parent AND r.detached_at IS NULL
                  AND (r.valid_to IS NULL OR r.valid_to > now())) THEN
        RAISE EXCEPTION 'AID10: agent % holds a role attachment that a registration would copy '
                        'to its successor; record this succession by hand; nothing was recorded',
                        p_parent
            USING ERRCODE = 'AID10';
    END IF;

    INSERT INTO public.agent_succession (child_agent_id, parent_agent_id, group_folder,
                                         snapshot_id)
    VALUES (p_child, p_parent, p_group_folder, v_snapshot);
    UPDATE public.agents a SET parent_agent_id = p_parent, updated_at = now()
     WHERE a.id = p_child AND a.parent_agent_id IS NULL;
    INSERT INTO public.security_events (event_type, agent_id, success, details)
    VALUES ('agent.identity_succession_recorded', p_child, true,
            jsonb_build_object('parent_agent_id', p_parent,
                               'group_folder', p_group_folder,
                               'snapshot_id', v_snapshot,
                               'operator_id', v_child_op,
                               'reason', p_reason,
                               'recorded_after_the_fact', true,
                               'session_user', session_user::text));

    RETURN QUERY SELECT true, v_snapshot, v_child_op;
END $$;

CREATE OR REPLACE FUNCTION public.epigraph_restore_role_successor(
    p_role text, p_root uuid, p_successor uuid, p_valid_to timestamptz, p_reason text)
RETURNS TABLE (out_step text, out_agent_id uuid, out_attachment_id uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_now        timestamptz := pg_catalog.now();
    v_root_row   uuid;
    v_root_to    timestamptz;
    v_root_new   boolean := false;
    v_found      uuid;
    v_folder     text;
    v_folders    bigint;
    v_row        record;
    v_pos        integer;
    v_bad        uuid;
    v_row_stale  boolean;
    v_below      uuid[];
    v_judged     uuid[] := ARRAY[p_successor];
    v_replace    uuid[] := '{}';
    v_stale      uuid[] := '{}';
    v_blocker    uuid;
    v_new        uuid;
    v_out        uuid[] := '{}';
BEGIN
    IF p_role IS NULL OR p_root IS NULL OR p_successor IS NULL OR p_reason IS NULL
       OR length(btrim(p_reason)) = 0 THEN
        RAISE EXCEPTION 'epigraph_restore_role_successor: the role, the root, the successor '
                        'and a reason are required'
            USING ERRCODE = '22004';
    END IF;
    IF p_root = p_successor THEN
        RAISE EXCEPTION 'epigraph_restore_role_successor: the successor is the root itself'
            USING ERRCODE = '22023',
                  HINT = 'Attach it by name with epigraph_attach_agent_to_role.';
    END IF;
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'ROL04: a restore runs only under READ COMMITTED (this transaction is '
                        '%): an older snapshot would miss a row committed since',
                        current_setting('transaction_isolation')
            USING ERRCODE = 'ROL04',
                  HINT = 'Nothing was written.';
    END IF;

    -- 166's insert guard's locks, in its order, before the first read.
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext('epigraph.operator_links'));
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext('epigraph.role_agents'));

    -- (1) The root: its live row made by name, or a new one (166's follow
    -- then copies into its successors' gaps, as for any attach).
    SELECT r.id, r.valid_to INTO v_root_row, v_root_to
      FROM public.role_agents r
     WHERE r.agent_id = p_root AND r.role = p_role
       AND r.inherited_from IS NULL AND r.detached_at IS NULL
       AND r.valid_from <= v_now AND (r.valid_to IS NULL OR v_now < r.valid_to)
     ORDER BY r.valid_from DESC
     LIMIT 1;
    IF v_root_row IS NOT NULL THEN
        IF p_valid_to IS NOT NULL AND p_valid_to IS DISTINCT FROM v_root_to THEN
            RAISE EXCEPTION 'epigraph_restore_role_successor: % already holds a live row made by '
                            'name for % (%), ending %; valid_to % would not apply',
                            p_root, p_role, v_root_row, COALESCE(v_root_to::text, 'never'),
                            p_valid_to
                USING ERRCODE = '22023',
                      HINT = 'Pass NULL (the successor ends with that row) or that row''s end.';
        END IF;
        out_step := 'root_already_attached';
    ELSE
        -- Only an identity the operator once attached BY NAME is a root this
        -- verb re-attaches. An identity that only ever held succession copies
        -- (a middle identity, its own detach sticky under 195) is not: naming
        -- it would undo that detach, or step around the real root's detach.
        IF NOT EXISTS (SELECT 1 FROM public.role_agents n
                        WHERE n.agent_id = p_root AND n.role = p_role
                          AND n.inherited_from IS NULL) THEN
            RAISE EXCEPTION 'ROL04: % was never attached by name to %, so it is not a root this '
                            'verb re-attaches: attaching it now would undo its own detach or step '
                            'around the detach of the root it descends from', p_root, p_role
                USING ERRCODE = 'ROL04',
                      HINT = 'Nothing was written. Name the identity the operator attached by '
                             'name, or attach this one with epigraph_attach_agent_to_role if '
                             'that is meant.';
        END IF;
        INSERT INTO public.role_agents (role, agent_id, valid_from, valid_to, reason)
        VALUES (p_role, p_root, v_now, p_valid_to, p_reason)
        RETURNING id INTO v_root_row;
        v_root_to := p_valid_to;
        v_root_new := true;
        out_step := 'root_attached';
    END IF;
    out_agent_id := p_root;
    out_attachment_id := v_root_row;
    RETURN NEXT;

    -- (2) Already attached by name: nothing to restore.
    SELECT r.id INTO v_found
      FROM public.role_agents r
     WHERE r.agent_id = p_successor AND r.role = p_role
       AND r.inherited_from IS NULL AND r.detached_at IS NULL
       AND r.valid_from <= v_now AND (r.valid_to IS NULL OR v_now < r.valid_to)
     LIMIT 1;
    IF v_found IS NOT NULL THEN
        out_step := 'successor_already_attached';
        out_agent_id := p_successor;
        out_attachment_id := v_found;
        RETURN NEXT;
        IF v_root_new THEN
            INSERT INTO public.security_events (event_type, agent_id, success, details)
            VALUES ('platform.role_successor_restored', p_successor, true,
                    jsonb_build_object('outcome', 'successor_already_attached',
                                       'role', p_role,
                                       'root', p_root,
                                       'root_attachment', v_root_row,
                                       'root_attached_now', true,
                                       'successor', p_successor,
                                       'successor_attachment', v_found,
                                       'detached', '[]'::jsonb,
                                       'stale', '[]'::jsonb,
                                       'descendants_still_out', '[]'::jsonb,
                                       'reason', p_reason,
                                       'recorded_by', session_user));
        END IF;
        RETURN;
    END IF;

    -- (3) Who may be restored. 179's folder rule, against the root.
    SELECT min(s.context_key), count(DISTINCT s.context_key) INTO v_folder, v_folders
      FROM public.agent_prompt_snapshots s
     WHERE s.agent_id = p_successor;
    IF v_folders <> 1
       OR NOT EXISTS (SELECT 1 FROM public.agent_prompt_snapshots s
                       WHERE s.agent_id = p_root AND s.context_key = v_folder) THEN
        RAISE EXCEPTION 'ROL04: % runs in % group folder(s) and must run in exactly one that % '
                        'runs in: a copy of %''s row would admit it nowhere, so it is not '
                        'restored', p_successor, v_folders, p_root, p_root
            USING ERRCODE = 'ROL04',
                  HINT = 'Nothing was written. Attach it by name with '
                         'epigraph_attach_agent_to_role if it is meant to be a member anyway.';
    END IF;
    -- 195: a detach of the successor itself is sticky.
    IF EXISTS (SELECT 1 FROM public.role_agents d
                WHERE d.agent_id = p_successor AND d.role = p_role
                  AND d.detached_at IS NOT NULL) THEN
        RAISE EXCEPTION 'ROL04: % holds a detached row for %: a detach of the identity itself is '
                        'sticky, and restoring its root does not undo it', p_successor, p_role
            USING ERRCODE = 'ROL04',
                  HINT = 'Nothing was written. Attach it by name with '
                         'epigraph_attach_agent_to_role if it is meant to be a member again.';
    END IF;
    -- Every un-detached row of the successor that overlaps the new window
    -- must be a copy whose chain passes through a row of the root, every row
    -- below that one live now. The agents of the copies below the root's row
    -- are judged by the lineage walk next.
    FOR v_row IN
        SELECT r.id, r.inherited_from
          FROM public.role_agents r
         WHERE r.agent_id = p_successor AND r.role = p_role AND r.detached_at IS NULL
           AND (r.valid_to IS NULL OR r.valid_to > v_now)
           AND (v_root_to IS NULL OR r.valid_from < v_root_to)
         ORDER BY r.valid_from, r.id
    LOOP
        IF v_row.inherited_from IS NULL THEN
            RAISE EXCEPTION 'ROL04: % already holds row % made by name for %, not live yet; '
                            'it is not replaced', p_successor, v_row.id, p_role
                USING ERRCODE = 'ROL04',
                      HINT = 'Nothing was written.';
        END IF;
        WITH RECURSIVE rs_chain (id, agent_id, inherited_from, live, depth) AS (
            SELECT h.id, h.agent_id, h.inherited_from,
                   h.detached_at IS NULL AND h.valid_from <= v_now
                       AND (h.valid_to IS NULL OR v_now < h.valid_to),
                   0
              FROM public.role_agents h
             WHERE h.id = v_row.id
            UNION ALL
            SELECT h.id, h.agent_id, h.inherited_from,
                   h.detached_at IS NULL AND h.valid_from <= v_now
                       AND (h.valid_to IS NULL OR v_now < h.valid_to),
                   c.depth + 1
              FROM public.role_agents h
              JOIN rs_chain c ON h.id = c.inherited_from
        ),
        rs_root (pos) AS (
            SELECT min(c.depth) FROM rs_chain c WHERE c.agent_id = p_root
        )
        SELECT rr.pos,
               (SELECT c.agent_id FROM rs_chain c
                 WHERE c.depth < rr.pos AND NOT c.live ORDER BY c.depth LIMIT 1),
               EXISTS (SELECT 1 FROM rs_chain c WHERE c.depth >= rr.pos AND NOT c.live),
               ARRAY(SELECT c.agent_id FROM rs_chain c
                      WHERE c.depth > 0 AND c.depth < rr.pos ORDER BY c.depth)
          INTO v_pos, v_bad, v_row_stale, v_below
          FROM rs_root rr;
        IF v_pos IS NULL THEN
            RAISE EXCEPTION 'ROL04: %''s attachment % to % was not copied through any row of %; '
                            'restoring % does not decide it', p_successor, v_row.id, p_role,
                            p_root, p_root
                USING ERRCODE = 'ROL04',
                      HINT = 'Nothing was written. Name the root the copy came from.';
        END IF;
        IF v_bad IS NOT NULL THEN
            RAISE EXCEPTION 'ROL04: %''s attachment % to % is copied through a row of % that is '
                            'detached or not live, below %: that identity''s own detach is not '
                            'undone by restoring %', p_successor, v_row.id, p_role, v_bad,
                            p_root, p_root
                USING ERRCODE = 'ROL04',
                      HINT = 'Nothing was written.';
        END IF;
        v_replace := v_replace || v_row.id;
        v_judged := v_judged || v_below;
        IF v_row_stale THEN
            v_stale := v_stale || v_row.id;
        END IF;
    END LOOP;
    IF cardinality(v_replace) = 0 THEN
        RAISE EXCEPTION 'ROL04: % holds no attachment to % copied through %: it was not cut off '
                        'by a detach of %', p_successor, p_role, p_root, p_root
            USING ERRCODE = 'ROL04',
                  HINT = 'Nothing was written. Attach it by name with '
                         'epigraph_attach_agent_to_role if it is meant to be a member.';
    END IF;
    -- 195's walk up `agent_succession`, through parents with no live row
    -- made by name (the root's row ends it): no identity reached but the
    -- root may hold a detached row for the role. Run BEFORE the "nothing to
    -- do" answer below: a successor whose copy chains through live rows is
    -- still out when it descends from another detached identity.
    WITH RECURSIVE rs_up (agent_id) AS (
        SELECT j FROM unnest(v_judged) AS j
        UNION
        SELECT s.parent_agent_id
          FROM rs_up u
          JOIN public.agent_succession s ON s.child_agent_id = u.agent_id
         WHERE NOT EXISTS (
                   SELECT 1 FROM public.role_agents dr
                    WHERE dr.agent_id = s.parent_agent_id AND dr.role = p_role
                      AND dr.inherited_from IS NULL AND dr.detached_at IS NULL
                      AND dr.valid_from <= v_now
                      AND (dr.valid_to IS NULL OR v_now < dr.valid_to))
    )
    SELECT u.agent_id INTO v_blocker
      FROM rs_up u
     WHERE u.agent_id <> p_root
       AND EXISTS (SELECT 1 FROM public.role_agents dd
                    WHERE dd.agent_id = u.agent_id AND dd.role = p_role
                      AND dd.detached_at IS NOT NULL)
     ORDER BY u.agent_id
     LIMIT 1;
    IF v_blocker IS NOT NULL THEN
        RAISE EXCEPTION 'ROL04: % descends from %, which holds a detached row for % and no live '
                        'row made by name: that detach cuts % off, and restoring % does not '
                        'undo it', p_successor, v_blocker, p_role, p_successor, p_root
            USING ERRCODE = 'ROL04',
                  HINT = 'Nothing was written.';
    END IF;

    IF cardinality(v_stale) = 0 THEN
        -- Every covering copy already chains through live rows (e.g. the
        -- root's follow just filled its gap) and the walk above reached no
        -- detached identity: the successor is admitted, nothing to restore.
        out_step := 'successor_unchanged';
        out_agent_id := p_successor;
        out_attachment_id := NULL;
        RETURN NEXT;
        IF v_root_new THEN
            INSERT INTO public.security_events (event_type, agent_id, success, details)
            VALUES ('platform.role_successor_restored', p_successor, true,
                    jsonb_build_object('outcome', 'successor_unchanged',
                                       'role', p_role,
                                       'root', p_root,
                                       'root_attachment', v_root_row,
                                       'root_attached_now', true,
                                       'successor', p_successor,
                                       'successor_attachment', NULL,
                                       'detached', '[]'::jsonb,
                                       'stale', '[]'::jsonb,
                                       'descendants_still_out', '[]'::jsonb,
                                       'reason', p_reason,
                                       'recorded_by', session_user));
        END IF;
        RETURN;
    END IF;

    -- (4) The act: retire the covering rows, attach the successor by name.
    UPDATE public.role_agents r
       SET detached_at = pg_catalog.now(), detached_by = session_user,
           detach_reason = 'replaced by an attachment made by name '
                           '(epigraph_restore_role_successor): ' || p_reason
     WHERE r.id = ANY (v_replace);
    FOR v_found IN SELECT x FROM unnest(v_replace) AS x LOOP
        out_step := 'copy_detached';
        out_agent_id := p_successor;
        out_attachment_id := v_found;
        RETURN NEXT;
    END LOOP;
    INSERT INTO public.role_agents (role, agent_id, valid_from, valid_to, reason)
    VALUES (p_role, p_successor, v_now, v_root_to, p_reason)
    RETURNING id INTO v_new;
    out_step := 'successor_attached';
    out_agent_id := p_successor;
    out_attachment_id := v_new;
    RETURN NEXT;

    -- Registered descendants of the successor whose live copy still chains
    -- through a row that is not live: reported, not changed.
    FOR v_found IN
        WITH RECURSIVE rs_down (agent_id) AS (
            SELECT s.child_agent_id FROM public.agent_succession s
             WHERE s.parent_agent_id = p_successor
            UNION
            SELECT s.child_agent_id
              FROM rs_down d
              JOIN public.agent_succession s ON s.parent_agent_id = d.agent_id
        )
        SELECT d.agent_id
          FROM rs_down d
         WHERE d.agent_id <> p_successor AND d.agent_id <> p_root
           AND EXISTS (
                   SELECT 1 FROM public.role_agents c
                    WHERE c.agent_id = d.agent_id AND c.role = p_role
                      AND c.inherited_from IS NOT NULL AND c.detached_at IS NULL
                      AND c.valid_from <= v_now AND (c.valid_to IS NULL OR v_now < c.valid_to)
                      AND EXISTS (
                              WITH RECURSIVE rs_up2 (id, inherited_from, live) AS (
                                  SELECT h.id, h.inherited_from,
                                         h.detached_at IS NULL AND h.valid_from <= v_now
                                             AND (h.valid_to IS NULL OR v_now < h.valid_to)
                                    FROM public.role_agents h WHERE h.id = c.inherited_from
                                  UNION ALL
                                  SELECT h.id, h.inherited_from,
                                         h.detached_at IS NULL AND h.valid_from <= v_now
                                             AND (h.valid_to IS NULL OR v_now < h.valid_to)
                                    FROM public.role_agents h
                                    JOIN rs_up2 x ON h.id = x.inherited_from
                              )
                              SELECT 1 FROM rs_up2 x WHERE NOT x.live))
           AND NOT EXISTS (
                   SELECT 1 FROM public.role_agents n
                    WHERE n.agent_id = d.agent_id AND n.role = p_role
                      AND n.inherited_from IS NULL AND n.detached_at IS NULL
                      AND n.valid_from <= v_now AND (n.valid_to IS NULL OR v_now < n.valid_to))
         ORDER BY d.agent_id
    LOOP
        v_out := v_out || v_found;
        out_step := 'descendant_still_out';
        out_agent_id := v_found;
        out_attachment_id := NULL;
        RETURN NEXT;
    END LOOP;

    -- (5) One audit row for the act, beside 166's per-row events.
    INSERT INTO public.security_events (event_type, agent_id, success, details)
    VALUES ('platform.role_successor_restored', p_successor, true,
            jsonb_build_object('outcome', 'restored',
                               'role', p_role,
                               'root', p_root,
                               'root_attachment', v_root_row,
                               'root_attached_now', v_root_new,
                               'successor', p_successor,
                               'successor_attachment', v_new,
                               'detached', to_jsonb(v_replace),
                               'stale', to_jsonb(v_stale),
                               'descendants_still_out', to_jsonb(v_out),
                               'reason', p_reason,
                               'recorded_by', session_user));
    RETURN;
END $$;

-- ===================================================================
-- OWNERS AND GRANTS. CREATE OR REPLACE kept the others'.
-- ===================================================================
REVOKE ALL ON public.agent_prompt_snapshot_parts FROM PUBLIC;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'GRANT SELECT, INSERT ON public.agent_prompt_snapshot_parts '
                'TO epigraph_maintenance';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_prompt_parts_key(text[], bytea[], '
                'text[], jsonb) TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_agent_prompt_snapshot_has_its_parts() '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_agent_prompt_history(uuid) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_agent_prompt_history(uuid) '
                'TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_agent_prompt_history_meta(uuid, integer, uuid, '
                'timestamptz, uuid, integer) OWNER TO epigraph_maintenance';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_agent_prompt_history_meta(uuid, '
                'integer, uuid, timestamptz, uuid, integer) TO epigraph_maintenance';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        -- 077's default privileges handed the app role every table privilege
        -- at CREATE; keep SELECT only (no policy admits a row), as 161.
        EXECUTE 'REVOKE ALL ON public.agent_prompt_snapshot_parts FROM epigraph_app';
        EXECUTE 'GRANT SELECT ON public.agent_prompt_snapshot_parts TO epigraph_app';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_agent_prompt_history(uuid) '
                'TO epigraph_app';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_agent_prompt_history_meta(uuid, '
                'integer, uuid, timestamptz, uuid, integer) TO epigraph_app';
    END IF;
END $$;
