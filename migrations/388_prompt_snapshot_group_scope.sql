-- 388: a prompt snapshot records its tenancy group, and a non-admin operator
-- reads only the snapshots of groups it writes (backlog 699e4d60; ruling on
-- its follow-up: a nullable group column filled by the host attestor).
--
-- ===================================================================
-- 1. WHY
--
-- 161's prompt-history gate admits an agent's operator (and admins) to the
-- WHOLE history: every snapshot of every readable lineage member, in every
-- group folder the identity ran in. One identity can run in several groups
-- (a shared identity: one key, one snapshot per group folder), so an
-- operator who writes group A read the prompt files, folder names and
-- metadata the identity ran with in group B as well. 268's listing and 276's
-- one-file read kept 161's gate, so all three request-path readers disclosed
-- B. The ruling: a non-admin operator reads only snapshots of groups it can
-- write (`epigraph_operator_writes_group`, 122); admins still read all.
-- A snapshot recorded only its folder name, which maps to no tenancy group
-- (199), so the group is now recorded with the snapshot.
--
-- ===================================================================
-- 2. THE CHANGE
--
-- (a) `agent_prompt_snapshots.group_id uuid NULL`, a foreign key to
--     `groups(id)` ON DELETE RESTRICT (a SET NULL would be an UPDATE the
--     guard refuses), with a partial index for the key's checks. NULL is
--     "the host named no group": every row written before 388 is NULL.
-- (b) 161's `epigraph_agent_prompt_snapshots_guard()` re-stated: a recorded
--     group never changes and is never cleared (55000); NULL to a group is
--     the one change it allows beyond 161's forward `last_seen`.
-- (c) 195's `epigraph_register_agent_identity` re-stated (signature, owner
--     and ACL unchanged): the snapshot document may carry `group_id` (absent
--     or null = unknown; otherwise a uuid string naming a group, else
--     22023 and nothing written). A new snapshot records it; an existing
--     snapshot of the same state with no group takes it (once); a recorded
--     group is kept. Recording a group writes the audit row; so does a
--     host naming a group other than the recorded one (the recorded group
--     is still kept). The row's `group_id` is the STORED group, `group_sent`
--     the one the host named, plus `group_recorded` and `group_mismatch`.
-- (d) The three request-path readers re-stated from their current bodies
--     (161 `epigraph_agent_prompt_history`, 268
--     `epigraph_agent_prompt_history_meta`, 276
--     `epigraph_agent_prompt_history_blob`), each with the same one-line
--     filter on the SNAPSHOT for a non-admin caller:
--       v_admin OR public.epigraph_operator_writes_group(v_principal, s.group_id)
--     `epigraph_operator_writes_group` is false for a NULL group, so a
--     snapshot with no group is readable by admins only. The gate (161's
--     admin assignment, AID06 refusal, per-member readable mark) and the walk
--     are unchanged, token for token. In 161 and 268 the filter is on the
--     snapshot join, so a readable member whose snapshots are all filtered is
--     listed as a member with no snapshot (as one that never registered) and
--     no filtered folder name is returned; paging is unchanged. In 276 it is
--     on the "does a readable snapshot name the key" test, so a file named
--     only by a filtered snapshot is a 404, and a file a visible snapshot
--     also names (blobs are shared) is served.
-- (e) `epigraph_maintenance` gets UPDATE on `group_id` (the registration
--     runs as it; also the operator's backfill path, guarded as in (b)).
--
-- PRECONDITION. Each re-stated body must be the one this file was written
-- from (md5 of `prosrc`: 195's registration, 161's history and guard, 268's
-- listing, 276's file read), else 388 refuses 55000 naming it and applies
-- nothing: a re-statement applied in between is reconciled by hand, never
-- silently overwritten.
--
-- ===================================================================
-- 3. DEPLOY ORDER, OPERATOR NOTE AND UNDO
--
-- No binary depends on 388 to keep working: the readers' signatures and
-- result shapes are unchanged. A binary that sends `group_id` in the
-- snapshot document needs 388 first (before it, the key is refused 22023).
--
-- OPERATOR-VISIBLE: from the moment 388 applies, every existing snapshot has
-- no group, so a non-admin operator's prompt-history listing shows its
-- agents' lineage with NO snapshots, and every file read is a 404. Admins
-- are unaffected. Registering again fills ONLY the snapshot whose state
-- (folder, model, files, in_prompt, blob_refused) equals the identity's
-- current state: once the host attestor sends each folder's group (the host
-- half), each identity's CURRENT snapshot per folder comes back on its next
-- registration, but every OLDER snapshot (a past state) stays NULL, readable
-- by admins only, until an operator backfills `group_id` on the maintenance
-- DSN (the guard allows NULL to a group, once). Restoring history therefore
-- needs the backfill; the host alone cannot do it.
--
-- NOT CHANGED: 199's `epigraph_agent_prompt_snapshot_at` and 366's
-- `epigraph_paper_ingest_records` still return a snapshot's id, model,
-- prompt hash and time with no group filter. Neither returns a folder name
-- or a file, and the registration refuses a second model or prompt hash for
-- one agent, so across groups they show only that a snapshot exists and
-- when.
--
-- UNDO (`docs/runbooks/388-undo.sql`): restores the five prior bodies, then
-- drops the column (every recorded group is lost).
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_bad text[];
BEGIN
    SELECT array_agg(f.sig ORDER BY f.sig) INTO v_bad
      FROM (VALUES
              ('public.epigraph_register_agent_identity(bytea, uuid, text, text, text, bytea, '
               'jsonb)', 'a792b630dd34b1ab8c36218b5cb698d1'),
              ('public.epigraph_agent_prompt_history(uuid)', 'b9238e5c9ed192ac48ba319dbdd82115'),
              ('public.epigraph_agent_prompt_history_meta(uuid, integer, uuid, timestamptz, '
               'uuid, integer)', '17230b545d722fc35a70ffb34c39b6ff'),
              ('public.epigraph_agent_prompt_history_blob(uuid, bytea)',
               '82cabadf690b073fb047f1407078efbb'),
              ('public.epigraph_agent_prompt_snapshots_guard()',
               'f1e6a18159a15538b96908b4af41071f')) AS f(sig, want)
     WHERE (SELECT md5(p.prosrc) FROM pg_catalog.pg_proc p
             WHERE p.oid = to_regprocedure(f.sig)) IS DISTINCT FROM f.want;
    IF v_bad IS NOT NULL THEN
        RAISE EXCEPTION '388: refusing to re-state %: not the body 388 was written from '
                        '(another migration re-stated it); reconcile by hand', v_bad
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===================================================================
-- (a) THE COLUMN
-- ===================================================================
ALTER TABLE public.agent_prompt_snapshots
    ADD COLUMN IF NOT EXISTS group_id uuid
        CONSTRAINT agent_prompt_snapshots_group_id_fkey
        REFERENCES public.groups(id) ON DELETE RESTRICT;
CREATE INDEX IF NOT EXISTS idx_agent_prompt_snapshots_group_id
    ON public.agent_prompt_snapshots (group_id) WHERE group_id IS NOT NULL;
COMMENT ON COLUMN public.agent_prompt_snapshots.group_id IS
    'The tenancy group of the snapshot''s folder, as the host attestor named it (388); NULL '
    'when it named none. A non-admin operator reads a snapshot only if it writes this group.';

-- ===================================================================
-- (b) THE GUARD (161's body; delta: a recorded group never changes)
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
    IF (NEW.id, NEW.agent_id, NEW.group_folder, NEW.model, NEW.prompt_hash, NEW.identity_md,
        NEW.global_claude_md, NEW.group_claude_md, NEW.learned_md, NEW.in_prompt,
        NEW.blob_refused, NEW.runner_version, NEW.host_sha, NEW.first_seen)
       IS DISTINCT FROM
       (OLD.id, OLD.agent_id, OLD.group_folder, OLD.model, OLD.prompt_hash, OLD.identity_md,
        OLD.global_claude_md, OLD.group_claude_md, OLD.learned_md, OLD.in_prompt,
        OLD.blob_refused, OLD.runner_version, OLD.host_sha, OLD.first_seen)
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
REVOKE EXECUTE ON FUNCTION public.epigraph_agent_prompt_snapshots_guard() FROM PUBLIC;

-- ===================================================================
-- (c) THE REGISTRATION (195's body; delta marked `-- 388`)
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
                                      'group_id']);  -- 388
    IF v_unknown IS NOT NULL THEN
        RAISE EXCEPTION 'epigraph_register_agent_identity: unknown snapshot keys %', v_unknown
            USING ERRCODE = '22023';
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
        INSERT INTO public.agent_prompt_blobs (blob_hash, codec, raw_size, content)
        VALUES (v_hash, 'zstd', v_size, decode(v_entry ->> 'content', 'hex'))
        ON CONFLICT (blob_hash) DO NOTHING;
        IF NOT FOUND THEN
            SELECT b.raw_size INTO v_stored FROM public.agent_prompt_blobs b
             WHERE b.blob_hash = v_hash;
            IF v_stored IS DISTINCT FROM v_size THEN
                RAISE EXCEPTION 'epigraph_register_agent_identity: blob % is stored with a '
                                'different size; refusing to record it',
                                v_entry ->> 'blob_hash'
                    USING ERRCODE = '22023';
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

    RETURN QUERY
    SELECT v_child, v_created, v_succ_rows > 0, v_snapshot, v_snap_new, v_key_new,
           v_child_op, v_inherited, v_link_live, v_reason;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_register_agent_identity(
    bytea, uuid, text, text, text, bytea, jsonb) FROM PUBLIC;

-- ===================================================================
-- (d) THE READERS (161's, 268's and 276's bodies; delta marked `-- 388`)
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_agent_prompt_history(p_agent uuid)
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
               identity_md bytea,
               global_claude_md_hash bytea,
               global_claude_md bytea,
               group_claude_md_hash bytea,
               group_claude_md bytea,
               learned_md_hash bytea,
               learned_md bytea)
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
           s.id, s.group_folder, s.model, s.prompt_hash, s.in_prompt, s.blob_refused,
           s.runner_version, s.host_sha, s.first_seen, s.last_seen,
           s.identity_md, bi.content,
           s.global_claude_md, bgl.content,
           s.group_claude_md, bgr.content,
           s.learned_md, bl.content
      FROM gated g
      LEFT JOIN public.agent_prompt_snapshots s ON g.ok AND s.agent_id = g.id
                                                -- 388: a non-admin reads a snapshot of a
                                                -- group it writes, never one with no group.
                                                AND (v_admin
                                                     OR public.epigraph_operator_writes_group(
                                                            v_principal, s.group_id))
      LEFT JOIN public.agent_prompt_blobs bi  ON bi.blob_hash  = s.identity_md
      LEFT JOIN public.agent_prompt_blobs bgl ON bgl.blob_hash = s.global_claude_md
      LEFT JOIN public.agent_prompt_blobs bgr ON bgr.blob_hash = s.group_claude_md
      LEFT JOIN public.agent_prompt_blobs bl  ON bl.blob_hash  = s.learned_md
     ORDER BY g.depth, s.first_seen, s.id;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_agent_prompt_history(uuid) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.epigraph_agent_prompt_history_meta(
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
               lineage_max_depth integer)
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
        SELECT a.id, a.depth, a.ok, s.id AS sid, s.group_folder, s.model, s.prompt_hash,
               s.in_prompt, s.blob_refused, s.runner_version, s.host_sha, s.first_seen,
               s.last_seen, s.identity_md, s.global_claude_md, s.group_claude_md,
               s.learned_md,
               COALESCE(s.first_seen, '-infinity'::timestamptz) AS k_seen,
               COALESCE(s.id, '00000000-0000-0000-0000-000000000000'::uuid) AS k_snap
          FROM admitted a
          LEFT JOIN public.agent_prompt_snapshots s
                 ON a.ok AND s.agent_id = a.id
                    -- 388: a non-admin lists a snapshot of a group it writes, never
                    -- one with no group (its folder name is not listed either).
                    AND (v_admin
                         OR public.epigraph_operator_writes_group(v_principal, s.group_id))
    )
    SELECT c.id,
           CASE WHEN c.depth = 0 THEN 'self'
                WHEN c.depth < 0 THEN 'ancestor'
                ELSE 'descendant' END,
           c.depth,
           c.ok,
           c.sid, c.group_folder, c.model, c.prompt_hash, c.in_prompt, c.blob_refused,
           c.runner_version, c.host_sha, c.first_seen, c.last_seen,
           c.identity_md, c.global_claude_md, c.group_claude_md, c.learned_md,
           e.lo, e.hi
      FROM cand c
     CROSS JOIN extent e
     WHERE p_after_depth IS NULL
        OR (pg_catalog.abs(c.depth), c.depth, c.id, c.k_seen, c.k_snap)
           > (pg_catalog.abs(p_after_depth), p_after_depth, p_after_agent,
              COALESCE(p_after_first_seen, '-infinity'::timestamptz),
              COALESCE(p_after_snapshot, '00000000-0000-0000-0000-000000000000'::uuid))
     ORDER BY pg_catalog.abs(c.depth), c.depth, c.id, c.k_seen, c.k_snap
     LIMIT v_limit;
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
         WHERE a.ok
           -- 388: as the listing: a non-admin reads through a snapshot of a group
           -- it writes, never one with no group.
           AND (v_admin OR public.epigraph_operator_writes_group(v_principal, s.group_id))
           AND p_blob_hash IN (s.identity_md, s.global_claude_md, s.group_claude_md,
                               s.learned_md))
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
REVOKE EXECUTE ON FUNCTION public.epigraph_agent_prompt_history_blob(uuid, bytea) FROM PUBLIC;

-- ===================================================================
-- (e) GRANTS. CREATE OR REPLACE kept every owner and ACL above.
-- ===================================================================
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'GRANT UPDATE (group_id) ON public.agent_prompt_snapshots '
                'TO epigraph_maintenance';
    END IF;
END $$;
