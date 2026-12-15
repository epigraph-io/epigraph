-- 424: a re-sent prompt frame that differs from the frame stored under its
-- hash is resolved by the writer, refused, or recorded; never silently
-- dropped (backlog 510d3fe3).
--
-- ===================================================================
-- 1. WHY
--
-- `agent_prompt_blobs` is content-addressed by the BLAKE3 of a prompt file's
-- RAW bytes and stores a zstd frame of them. The database runs neither
-- algorithm, so nothing in it checks that a stored frame decodes to its key.
-- 388's registration inserts each frame `ON CONFLICT (blob_hash) DO NOTHING`
-- and compares only `raw_size`, so the FIRST frame stored under a key wins
-- forever (the table is append-only) and every later frame for that key is
-- dropped unseen. A frame of the wrong text, from a writer's encoder fault,
-- therefore withholds that file from every history that names the key (the
-- readers verify and withhold), and a later correct registration of the same
-- text succeeds without anyone learning the stored frame is bad.
--
-- A byte comparison alone cannot decide it: zstd frames are not canonical, so
-- the same text compressed by another library version or level differs byte
-- for byte and must still be accepted. Only a writer that decompresses can
-- tell "the same text, compressed differently" from "other text under this
-- key", and the attestor, the only role that registers, cannot read the
-- blob table.
--
-- ===================================================================
-- 2. THE CHANGE
--
-- (a) `epigraph_agent_prompt_stored_frame(blob_hash bytea, content bytea)`, a
--     new SECURITY DEFINER read executable by `epigraph_identity_attestor`
--     alone: the frame stored under `blob_hash` when one is stored AND its
--     bytes differ from `content` (the frame the caller is about to send);
--     NULL when none is stored or it is byte-equal. 22023 for a key that is
--     not 32 bytes or a NULL frame. The byte comparison saves a transfer and
--     is NOT an access limit: any other frame (an empty one included) returns
--     the stored one, so (a) returns the frame stored under a key the caller
--     names. That is acceptable while the attestor is a single host, which
--     already holds every group's prompt files, can already store a frame
--     under any key, and has no SELECT on `agent_prompt_snapshots` (so it
--     cannot enumerate keys). A second host or tenant sharing the attestor
--     role, or blob keys readable by it anywhere, would widen what (a)
--     discloses, and must revisit it.
-- (b) 388's `epigraph_register_agent_identity` re-stated (signature, result
--     shape, owner and ACL unchanged; delta marked `-- 424`). On a conflict
--     (a frame under a stored key) whose bytes differ from the stored frame:
--       * the document carries `frames_reconciled: true` (the writer read
--         each stored frame through (a), verified it, and sends it back):
--         refused `AID11`, nothing written. It means another writer stored a
--         frame after this one read; the writer reads again;
--       * otherwise (a writer that does not reconcile, e.g. one built before
--         424): accepted as in 388, the stored frame kept, and the conflict
--         recorded as ONE `security_events` row,
--         `event_type = 'agent.identity_prompt_frame_conflict'`,
--         `success = false`, naming each file, its key and the SHA-256 of
--         both frames. The type is in 161's reserved `agent.identity_`
--         family, so only a definer can write one (a request DSN cannot
--         forge or pre-empt it). It is recorded once per identity, group
--         folder and set of conflicting frames: a writer that re-registers on
--         every spawn records a recompression once, not on every spawn, and
--         a conflict the snapshot already holds (a bad frame stored at the
--         identity's first registration, a good one sent later) is still
--         recorded the first time it is seen.
--     `frames_reconciled` must be a boolean (else 22023, nothing written).
--     A byte-equal frame, a new key and every other path are unchanged.
--
-- The repository writer (`AgentIdentityRepository::register`) reconciles:
-- for each stored file it reads (a); a stored frame that does not decode to
-- its key refuses the registration before anything is sent (the file could
-- never be read back); one that does is the same text, and its bytes are
-- re-sent. A writer that calls the definer directly gets the same contract
-- by doing the same; until it does, its conflicts are recorded, not refused.
--
-- PRECONDITION. The registration body must be the one this file was written
-- from (md5 of 388's `prosrc`), else 424 refuses 55000 and applies nothing:
-- a re-statement applied in between is reconciled by hand, never silently
-- overwritten.
--
-- ===================================================================
-- 3. DEPLOY ORDER AND UNDO
--
-- Apply 424 BEFORE a binary that reconciles: such a binary calls (a) (42883
-- before 424) and sends `frames_reconciled` (22023 before 424). Binaries and
-- hosts that do not reconcile keep working unchanged on 424.
--
-- UNDO (`docs/runbooks/424-undo.sql`): restores 388's registration and drops
-- (a). Roll back a reconciling binary first. Recorded conflict events stay.
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_got text;
BEGIN
    SELECT md5(p.prosrc) INTO v_got
      FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_register_agent_identity(bytea, uuid, '
                                   'text, text, text, bytea, jsonb)');
    IF v_got IS DISTINCT FROM '381ece5f6dc49000b41fbea70e4cb66d' THEN
        RAISE EXCEPTION '424: refusing to re-state epigraph_register_agent_identity: not the '
                        'body 424 was written from (another migration re-stated it); '
                        'reconcile by hand'
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===================================================================
-- (a) THE STORED-FRAME READ
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_agent_prompt_stored_frame(
    p_blob_hash bytea,
    p_content   bytea)
RETURNS bytea
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_stored bytea;
BEGIN
    IF p_blob_hash IS NULL OR pg_catalog.octet_length(p_blob_hash) <> 32 THEN
        RAISE EXCEPTION 'epigraph_agent_prompt_stored_frame: the key must be 32 bytes'
            USING ERRCODE = '22023';
    END IF;
    IF p_content IS NULL THEN
        RAISE EXCEPTION 'epigraph_agent_prompt_stored_frame: the frame to compare is required'
            USING ERRCODE = '22023';
    END IF;
    SELECT b.content INTO v_stored
      FROM public.agent_prompt_blobs b
     WHERE b.blob_hash = p_blob_hash;
    IF v_stored IS NULL OR v_stored = p_content THEN
        RETURN NULL;
    END IF;
    RETURN v_stored;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_agent_prompt_stored_frame(bytea, bytea) FROM PUBLIC;
COMMENT ON FUNCTION public.epigraph_agent_prompt_stored_frame(bytea, bytea) IS
    'The frame stored under a prompt-file key the caller names (NULL when none is stored or it '
    'is byte-equal to the caller''s frame); the identity attestor''s alone (424). The caller '
    'decompresses and verifies it.';

-- ===================================================================
-- (b) THE REGISTRATION (388's body; delta marked `-- 424`)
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
    c_files      constant text[] := ARRAY['identity_md', 'global_claude_md',
                                          'group_claude_md', 'learned_md'];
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
    v_blob       bytea[] := ARRAY[NULL, NULL, NULL, NULL]::bytea[];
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
    i            integer;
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
    SELECT array_agg(k ORDER BY k) INTO v_unknown
      FROM jsonb_object_keys(p_snapshot) AS k
     WHERE k <> ALL (c_files || ARRAY['in_prompt', 'runner_version', 'host_sha',
                                      'group_id', 'frames_reconciled']);  -- 388, 424
    IF v_unknown IS NOT NULL THEN
        RAISE EXCEPTION 'epigraph_register_agent_identity: unknown snapshot keys %', v_unknown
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
    FOR i IN 1 .. 4 LOOP
        v_entry := p_snapshot -> c_files[i];
        CONTINUE WHEN v_entry IS NULL OR jsonb_typeof(v_entry) = 'null';
        IF jsonb_typeof(v_entry) <> 'object' THEN
            RAISE EXCEPTION 'epigraph_register_agent_identity: snapshot.% must be null or an object',
                            c_files[i]
                USING ERRCODE = '22023';
        END IF;
        IF v_entry ? 'refused' THEN
            IF v_entry <> '{"refused": true}'::jsonb THEN
                RAISE EXCEPTION 'epigraph_register_agent_identity: a refused file is exactly '
                                '{"refused": true} (snapshot.%)', c_files[i]
                    USING ERRCODE = '22023';
            END IF;
            v_refused := v_refused || c_files[i];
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
                            c_files[i]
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
                                    v_entry ->> 'blob_hash', c_files[i]
                        USING ERRCODE = 'AID11';
                END IF;
                v_conflicts := v_conflicts || jsonb_build_array(jsonb_build_object(
                    'file', c_files[i],
                    'blob_hash', v_entry ->> 'blob_hash',
                    'stored_frame_sha256', encode(pg_catalog.sha256(v_stored_frame), 'hex'),
                    'sent_frame_sha256', encode(pg_catalog.sha256(v_frame), 'hex')));
            END IF;
        END IF;
        v_blob[i] := v_hash;
    END LOOP;

    INSERT INTO public.agent_prompt_snapshots
           (agent_id, group_folder, model, prompt_hash, identity_md, global_claude_md,
            group_claude_md, learned_md, in_prompt, blob_refused, runner_version, host_sha,
            group_id)  -- 388
    VALUES (v_child, p_group_folder, p_model, p_prompt_hash, v_blob[1], v_blob[2],
            v_blob[3], v_blob[4], v_in_prompt, v_refused,
            p_snapshot ->> 'runner_version', p_snapshot ->> 'host_sha', v_group)
    ON CONFLICT ON CONSTRAINT agent_prompt_snapshots_one_per_state DO NOTHING
    RETURNING id INTO v_snapshot;
    IF v_snapshot IS NOT NULL THEN
        v_snap_new := true;
        v_group_set := v_group IS NOT NULL;  -- 388
    ELSE
        SELECT s.id, s.group_id INTO v_snapshot, v_prev_group  -- 388: and its group
          FROM public.agent_prompt_snapshots s
         WHERE s.agent_id = v_child AND s.group_folder = p_group_folder AND s.model = p_model
           AND s.identity_md IS NOT DISTINCT FROM v_blob[1]
           AND s.global_claude_md IS NOT DISTINCT FROM v_blob[2]
           AND s.group_claude_md IS NOT DISTINCT FROM v_blob[3]
           AND s.learned_md IS NOT DISTINCT FROM v_blob[4]
           AND s.in_prompt = v_in_prompt AND s.blob_refused = v_refused;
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
                           WHERE s.agent_id = v_child AND s.group_folder <> p_group_folder) THEN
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
                                   AND s.group_folder <> p_group_folder);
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
REVOKE EXECUTE ON FUNCTION public.epigraph_register_agent_identity(
    bytea, uuid, text, text, text, bytea, jsonb) FROM PUBLIC;

-- ===================================================================
-- OWNER AND ACL of (a): as 161's registration. Owned by the maintenance
-- role (its policies admit the definer's read), executable by the attestor
-- alone; the owner's own EXECUTE is revoked last.
-- ===================================================================
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_agent_prompt_stored_frame(bytea, bytea) '
                'OWNER TO epigraph_maintenance';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_identity_attestor') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_agent_prompt_stored_frame(bytea, '
                'bytea) TO epigraph_identity_attestor';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance')
       AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_identity_attestor') THEN
        EXECUTE 'REVOKE EXECUTE ON FUNCTION public.epigraph_agent_prompt_stored_frame(bytea, '
                'bytea) FROM epigraph_maintenance';
    END IF;
END $$;
