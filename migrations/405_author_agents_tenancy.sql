-- 405: a document ingest's name-derived author nodes carry the ingest's
-- tenancy (backlog 34864fb5, the author-agent half of
-- docs/tenancy/papers-tenancy-followup.md section 7).
--
-- ===================================================================
-- 0. WHY THIS FILE EXISTS
-- ===================================================================
--
-- Migration 246 gave an ingested paper's own row the ingest's tenancy. Its
-- AUTHOR NODES stayed world-readable: 077's `agents_identity` is
-- `USING (true)`, and the walk creates one `agents` row per new author name
-- (`did_key_for_author`, key kind `seed-derived`) whatever the ingest's
-- `visibility`. So a `team` or `private` ingest of a document by a new
-- author put that author's name in front of every caller (`find_agent`,
-- `get_agent`, `GET /api/v1/agents`), and every scope's ingest of one name
-- shared one node. 077's comment called the row universally readable
-- because authorship must render on PUBLIC claims; that still holds for
-- every PRINCIPAL (OAuth-derived, registered humans, system agents, operated
-- agents) and for every public author node, and this file keeps them so.
-- It narrows only the new kind of row below.
--
-- ===================================================================
-- 1. WHAT IT DOES
-- ===================================================================
--
--   1. `agents.scope_group_id`: the owning group of a GROUP author node,
--      NULL for every other agent (an instance-wide identity, as every agent
--      was before 405). `agents` stays tier B (069's `tenancy_exempt` row):
--      NOT the tier-A `visibility` / `owner_group_id` pair, which would enrol
--      the table in the tier-A machinery (074's no-default rule and its
--      re-application, a FORCE, the backfill ledger, the operator regroup's
--      node types) that the principal writers cannot meet without restating
--      the OAuth mint definers (077, 241, 311), which insert agents naming
--      neither column.
--   2. `agents.scoped_name_key`: the name-derived key of a group author
--      node. 001's `UNIQUE (public_key)` is kept exactly as it is (077, 241
--      and 311 infer it in `ON CONFLICT (public_key)`, and a signer is found
--      by its key); so a group node cannot hold the name-derived key the
--      public node of that name holds. Its `public_key` is the public half of
--      a freshly generated keypair whose secret is discarded (not a verifier;
--      `key_kind = 'seed-derived'`, the one non-verifier kind the application
--      role may insert, 230), and the group finds its node again by
--      `(scope_group_id, scoped_name_key)`, unique per group. Why not a key
--      derived from (name, group): `POST /api/v1/agents` accepts any
--      seed-derived key, so a unique violation on a computable key would tell
--      an outsider that a group holds a private author of that name.
--   3. CHECKs: the scope and the scoped key are set together, and a scoped
--      row is a seed-derived author node owned by a real group. So no
--      principal can ever be scoped: an OAuth (`derived`) or signer
--      (`ed25519`) row fails the CHECK whoever writes it. The application
--      role cannot UPDATE either column at all (118 grants it named columns
--      only), so no application session re-tenants an agent.
--   4. Row security: `agents_identity` (077, `USING (true)`) reads an
--      unscoped agent as before, and a scoped one only in a session whose
--      read set holds its group (or a maintenance / definer session). The
--      mint (`epigraph_provision_oauth_agent`) and `Viewer::resolve` read
--      principals, which are unscoped, on their definer paths as before;
--      126's elevated read arm is untouched. A RESTRICTIVE INSERT policy
--      admits a scoped row only for a group the session writes.
--   5. `epigraph_node_tenancy` gets an `agent` arm for a scoped node and
--      `epigraph_propagate_tenancy` meets a scoped `agent` endpoint with its
--      group, so `authored` and `asserts` edges from a group author node are
--      group edges owned by that group (retractable by its writers), and a
--      re-tenanted claim's edges keep the node's group. Every other agent
--      answers ('public', world), exactly the fallback it got before. 258's
--      and 354's bodies otherwise byte for byte (md5-guarded below).
--      `epigraph_publicize_claims` / `epigraph_share_claims_with_team` are
--      NOT re-stated: they meet through `epigraph_node_tenancy`.
--
-- NOT in this file (backlog 34864fb5, still open): widening or merging a
-- group author node into the target scope on publicize / share (a strong
-- identifier merges, a name-only match is a match candidate), and the
-- narrowing rule.
--
-- ===================================================================
-- 2. DEPLOY AND UNDO
-- ===================================================================
--
-- Locks: the ADD COLUMN takes ACCESS EXCLUSIVE on `agents`, held until the
-- migration commits, so the constraint validation and the (empty) unique
-- index build that follow it run under it too, each a scan of `agents`.
-- While it waits for the lock (at most 3s) and holds it, token mints and
-- every read of `agents` queue behind it. Measure `SELECT count(*),
-- pg_size_pretty(pg_total_relation_size('public.agents')) FROM agents`
-- first, and migrate in a quiet window with no long transaction on `agents`.
-- Deploy order: migrate FIRST, then roll the binary. A 405 binary reads
-- `agents.scoped_name_key` on every agent card (`find_agent`, `get_agent`)
-- and writes both new columns on every team or private document ingest, so
-- on a database below 405 those fail (42703). A pre-405 binary on a 405
-- database is safe: it never writes a scoped row.
-- A scoped node's group cannot be deleted while the node exists (the FK is
-- ON DELETE RESTRICT). Migrate as the migration role (a superuser or the
-- table owner). Undo: `docs/runbooks/405-undo.sql` (refuses while any group
-- author node exists, and over a later re-statement of either function).

SET LOCAL lock_timeout = '3s';

-- ===================================================================
-- GUARD: re-state only the bodies this file was written from (258's
-- `epigraph_node_tenancy`, 354's `epigraph_propagate_tenancy`)
-- ===================================================================
DO $$
DECLARE v_node text; v_prop text;
BEGIN
    SELECT md5(p.prosrc) INTO v_node FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_node_tenancy(uuid, text)');
    SELECT md5(p.prosrc) INTO v_prop FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_propagate_tenancy()');
    IF (v_node, v_prop) IS DISTINCT FROM
       ('c51b638fb6d943fa599dd2fef68e7892', '27cbfcdef05f5ef4f9e6930dcb081918') THEN
        RAISE EXCEPTION '405: epigraph_node_tenancy (prosrc md5 %) or '
                        'epigraph_propagate_tenancy (%) is not the body 405 builds on '
                        '(258''s, 354''s). Another migration re-bodied it; nothing was changed',
                        COALESCE(v_node, '(absent)'), COALESCE(v_prop, '(absent)')
              USING ERRCODE = '55000',
                    HINT = 'Re-state the MERGED body in a later migration instead.';
    END IF;
END $$;

DO $$
DECLARE r record;
BEGIN
    FOR r IN SELECT column_name, data_type
               FROM information_schema.columns
              WHERE table_schema = 'public' AND table_name = 'agents'
                AND column_name IN ('scope_group_id', 'scoped_name_key')
    LOOP
        RAISE EXCEPTION
            'public.agents.% already exists (data_type=%). Reconcile by hand, then re-run.',
            r.column_name, r.data_type
          USING ERRCODE = '55000';
    END LOOP;
END $$;

-- ===================================================================
-- 1. COLUMNS AND CONSTRAINTS
-- ===================================================================
-- Nullable, no default: a catalog-only ADD, every existing row unscoped.
ALTER TABLE public.agents
    ADD COLUMN scope_group_id uuid,
    ADD COLUMN scoped_name_key bytea;

ALTER TABLE public.agents
    ADD CONSTRAINT agents_scope_group_fkey
        FOREIGN KEY (scope_group_id) REFERENCES public.groups(id) ON DELETE RESTRICT NOT VALID,
    -- The scope and the scoped name key come together, 32 bytes.
    ADD CONSTRAINT agents_scoped_name_key_shape CHECK (
        (scope_group_id IS NULL) = (scoped_name_key IS NULL)
        AND (scoped_name_key IS NULL OR octet_length(scoped_name_key) = 32)) NOT VALID,
    -- Only a name-derived author node may be scoped: never a principal.
    ADD CONSTRAINT agents_scoped_row_is_an_author_node CHECK (
        scope_group_id IS NULL
        OR (key_kind = 'seed-derived'
            AND scope_group_id NOT IN (
                  '00000000-0000-0000-0000-000000000000'::uuid,
                  '00000000-0000-0000-0000-00000000dead'::uuid))) NOT VALID;

ALTER TABLE public.agents VALIDATE CONSTRAINT agents_scope_group_fkey;
ALTER TABLE public.agents VALIDATE CONSTRAINT agents_scoped_name_key_shape;
ALTER TABLE public.agents VALIDATE CONSTRAINT agents_scoped_row_is_an_author_node;

-- One author node per name per group. Empty when created (no row is scoped).
CREATE UNIQUE INDEX agents_scope_group_name_key
    ON public.agents (scope_group_id, scoped_name_key)
    WHERE scope_group_id IS NOT NULL;

-- ===================================================================
-- 2. ROW SECURITY
-- ===================================================================
DROP POLICY IF EXISTS agents_identity ON public.agents;
CREATE POLICY agents_identity ON public.agents FOR SELECT TO PUBLIC
    USING (
        scope_group_id IS NULL
        OR (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR scope_group_id = ANY ((SELECT public.epigraph_session_groups())::uuid[]));

-- Grants nothing: every insert is still decided by 077's `agents_provision`
-- and 344's consent-stamp policy. A scoped row needs a group the session writes.
DROP POLICY IF EXISTS agents_scoped_row_writable ON public.agents;
CREATE POLICY agents_scoped_row_writable ON public.agents
    AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (
        scope_group_id IS NULL
        OR (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR scope_group_id = ANY ((SELECT public.epigraph_writable_groups())::uuid[]));

-- ===================================================================
-- 3. THE ORACLE: 258's body plus the agent arm
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_node_tenancy(p_id uuid, p_type text)
RETURNS TABLE (g uuid, v character varying(16))
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
    IF p_type = 'claim' THEN
        RETURN QUERY SELECT c.owner_group_id, c.visibility FROM public.claims c WHERE c.id = p_id;
    ELSIF p_type = 'evidence' THEN
        RETURN QUERY SELECT e.owner_group_id, e.visibility FROM public.evidence e WHERE e.id = p_id;
    ELSIF p_type = 'workflow' THEN
        -- 219: a plan's row carries its tenancy since 183.
        RETURN QUERY SELECT w.owner_group_id, w.visibility FROM public.workflows w WHERE w.id = p_id;
    ELSIF p_type = 'paper' THEN
        -- 246: a paper's row carries its ingest's tenancy.
        RETURN QUERY SELECT p.owner_group_id, p.visibility FROM public.papers p WHERE p.id = p_id;
    ELSIF p_type = 'frame' THEN
        -- 258: the four registries carry their tenancy since 062.
        RETURN QUERY SELECT f.owner_group_id, f.visibility FROM public.frames f WHERE f.id = p_id;
    ELSIF p_type = 'context' THEN
        RETURN QUERY SELECT x.owner_group_id, x.visibility FROM public.contexts x WHERE x.id = p_id;
    ELSIF p_type = 'perspective' THEN
        RETURN QUERY SELECT p.owner_group_id, p.visibility FROM public.perspectives p WHERE p.id = p_id;
    ELSIF p_type = 'community' THEN
        RETURN QUERY SELECT m.owner_group_id, m.visibility FROM public.communities m WHERE m.id = p_id;
    ELSIF p_type = 'agent' THEN
        -- 405: a group author node carries its ingest's tenancy. Every other
        -- agent (no scope) finds no row here and gets the old answer below.
        RETURN QUERY SELECT a.scope_group_id, 'group'::character varying(16)
                       FROM public.agents a
                      WHERE a.id = p_id AND a.scope_group_id IS NOT NULL;
    END IF;
    -- An edge pointing at an unscoped agent or a task has no tenancy of its own,
    -- so it contributes 'public' to the meet and never BLOCKS privatization.
    IF NOT FOUND THEN
        RETURN QUERY SELECT '00000000-0000-0000-0000-000000000000'::uuid,
                            'public'::character varying(16);
    END IF;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_node_tenancy(uuid, text) FROM PUBLIC;

-- ===================================================================
-- 4. A RE-TENANT: 354's epigraph_propagate_tenancy plus the agent joins
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_propagate_tenancy() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public, pg_temp AS $$
DECLARE t text; expected bigint; actual bigint; pin_skip text;
        derived text[] := ARRAY[
          'triples','entity_mentions','claim_versions','mass_functions',
          'ds_combined_beliefs','ds_bayesian_divergence','claim_frames',
          'evidence',
          'challenges','reasoning_traces','experiment_triples',
          'experiment_entity_mentions','claim_clusters','claim_cluster_membership',
          'claim_neighborhood_membership','claim_signature_revocations'];
        writer_tables text[] := ARRAY['evidence','mass_functions','reasoning_traces'];
BEGIN
    -- The firing gate. MUST stay ahead of the assertion below.
    IF NOT EXISTS (
        SELECT 1 FROM changed ch JOIN prev p ON p.id = ch.id
         WHERE (ch.owner_group_id, ch.visibility)
               IS DISTINCT FROM (p.owner_group_id, p.visibility))
    THEN RETURN NULL; END IF;

    IF NOT public.epigraph_definer_bypass() THEN
        RAISE EXCEPTION 'epigraph tenancy: propagation requires a maintenance-role '
                        'owner; refusing to run RLS-filtered' USING ERRCODE = '42501';
    END IF;
    FOREACH t IN ARRAY derived LOOP
        -- 110: a PINNED evidence row is left to the statement after the loop.
        -- (An IF, not a conditional expression: `tenancy_triggers.rs` counts
        -- this body's conditional expressions to pin the edges meet at three.)
        IF t = 'evidence' THEN
            pin_skip := ' AND NOT EXISTS (SELECT 1 FROM public.evidence_visibility_pins vp'
                        ' WHERE vp.evidence_id = d.id)';
        ELSE
            pin_skip := '';
        END IF;
        -- 114: a WRITER-OWNED row is left to the statement after the loop.
        IF t = ANY (writer_tables) THEN
            pin_skip := pin_skip || ' AND NOT d.writer_owned';
        END IF;
        -- 168 (R-CH1): an OUTSIDER's challenge is the challenger's, and it
        -- never follows the claim, so it is not in `writer_tables` and the
        -- narrowing statement after the loop does not re-own it either.
        IF t = 'challenges' THEN
            pin_skip := pin_skip || ' AND NOT d.writer_owned';
        END IF;
        EXECUTE format(
          'SELECT count(*) FROM %I d JOIN changed ch ON ch.id = d.claim_id
             WHERE (d.owner_group_id, d.visibility)
                   IS DISTINCT FROM (ch.owner_group_id, ch.visibility)', t) || pin_skip
          INTO expected;
        EXECUTE format(
          'UPDATE %I d SET owner_group_id = ch.owner_group_id, visibility = ch.visibility
             FROM changed ch
            WHERE ch.id = d.claim_id
              AND (d.owner_group_id, d.visibility)
                  IS DISTINCT FROM (ch.owner_group_id, ch.visibility)', t) || pin_skip;
        GET DIAGNOSTICS actual = ROW_COUNT;
        IF actual <> expected THEN
            RAISE EXCEPTION 'epigraph tenancy: propagation to % updated % of % rows '
                            '(RLS filtered?)', t, actual, expected;
        END IF;
    END LOOP;
    -- 110: PINNED evidence. Never widened, owner never changed.
    SELECT count(*) INTO expected
      FROM public.evidence d
      JOIN changed ch ON ch.id = d.claim_id
      JOIN public.evidence_visibility_pins vp ON vp.evidence_id = d.id
     WHERE d.visibility IS DISTINCT FROM 'group'::character varying(16);
    IF expected > 0 THEN
        UPDATE public.evidence d
           SET visibility = 'group'::character varying(16)
          FROM changed ch, public.evidence_visibility_pins vp
         WHERE ch.id = d.claim_id
           AND vp.evidence_id = d.id
           AND d.visibility IS DISTINCT FROM 'group'::character varying(16);
        GET DIAGNOSTICS actual = ROW_COUNT;
        IF actual <> expected THEN
            RAISE EXCEPTION 'epigraph tenancy: propagation to pinned evidence updated % '
                            'of % rows (RLS filtered?)', actual, expected;
        END IF;
    END IF;
    -- 114: WRITER-OWNED rows. While the claim stays public they are left
    -- alone: their owner is the writer's whoever the claim moves to, and their
    -- visibility is already the claim's (or narrower, for pinned evidence).
    -- When the claim NARROWS to non-public they become the claim's: owner and
    -- visibility follow the claim and the flag is cleared (review finding W5).
    -- Keeping the writer as owner there would leave rows about a private claim
    -- readable by the writer's group and hidden from the claim's own owner,
    -- which is sequestering evidence from the one party who now holds the
    -- claim; privatization's seal already encrypts every evidence row of the
    -- claim with the claim group's key, the writer's included. Pinned evidence
    -- is re-owned too (its visibility is 'group' either way, set above).
    -- Issued only when a count finds a row to change.
    FOREACH t IN ARRAY writer_tables LOOP
        EXECUTE format(
          'SELECT count(*) FROM %I d JOIN changed ch ON ch.id = d.claim_id
             WHERE d.writer_owned
               AND ch.visibility IS DISTINCT FROM ''public''', t)
          INTO expected;
        IF expected > 0 THEN
            EXECUTE format(
              'UPDATE %I d SET owner_group_id = ch.owner_group_id,
                               visibility     = ch.visibility,
                               writer_owned   = false
                 FROM changed ch
                WHERE ch.id = d.claim_id
                  AND d.writer_owned
                  AND ch.visibility IS DISTINCT FROM ''public''', t);
            GET DIAGNOSTICS actual = ROW_COUNT;
            IF actual <> expected THEN
                RAISE EXCEPTION 'epigraph tenancy: propagation to writer-owned % updated % '
                                'of % rows (RLS filtered?)', t, actual, expected;
            END IF;
        END IF;
    END LOOP;
    -- 354: the fragment arm (089, 218) went with the tables it wrote.
    -- Edges are the MEET of their (possibly changed) endpoints, recomputed from
    -- BOTH endpoints (072's header). 122 (OB6): the edges touching the batch
    -- are found by two equi-joins (source side, target side) instead of one OR
    -- join, and each endpoint's tenancy is read by a join, not by one
    -- `epigraph_node_tenancy` call per endpoint; same edges, same meet.
    -- 219: a `workflow` endpoint is met with its OWN row (183's columns), as
    -- `epigraph_node_tenancy` now meets it.
    -- 246: so is a `paper` endpoint (246's columns).
    -- 258: so is a `frame`, `context`, `perspective` or `community` endpoint
    -- (062's columns on the four registries).
    -- 405: so is a group author node at an `agent` endpoint (its
    -- `scope_group_id`); an unscoped agent joins nothing and stays public.
    -- 284: a DECLARED edge (260's record) only narrows: `mm` is the meet, and
    -- `epigraph_edge_declared_meet` gives a declared edge the meet intersected
    -- with its declaration (the privatization re-meet's rule) and a derived
    -- edge the meet itself. `m.v` stays the MEET's visibility, so the
    -- statement still writes only where the meet is `group`.
    UPDATE public.edges e
       SET owner_group_id    = m.g,
           visibility        = m.v,
           co_owner_group_id = m.co
      FROM (
        SELECT mm.id, d.g, mm.v, d.co
          FROM (
        SELECT DISTINCT e2.id, e2.dg, e2.dco,
               CASE WHEN s.v = 'public' AND t.v = 'public'
                         THEN '00000000-0000-0000-0000-000000000000'::uuid
                    WHEN s.v = 'public' THEN t.g
                    WHEN t.v = 'public' THEN s.g
                    ELSE s.g END AS g,
               CASE WHEN s.v = 'public' AND t.v = 'public'
                         THEN 'public'::character varying(16)
                    ELSE 'group'::character varying(16) END AS v,
               CASE WHEN s.v = 'group' AND t.v = 'group' AND s.g <> t.g
                         THEN t.g
                    ELSE NULL END AS co
          FROM (SELECT x.id, x.source_id, x.source_type, x.target_id, x.target_type,
                       x.declared_owner_group_id AS dg, x.declared_co_owner_group_id AS dco
                  FROM public.edges x
                  JOIN changed ch ON x.source_id = ch.id AND x.source_type = 'claim'
                UNION
                SELECT x.id, x.source_id, x.source_type, x.target_id, x.target_type,
                       x.declared_owner_group_id AS dg, x.declared_co_owner_group_id AS dco
                  FROM public.edges x
                  JOIN changed ch ON x.target_id = ch.id AND x.target_type = 'claim') e2
          LEFT JOIN public.claims   sc ON e2.source_type = 'claim'    AND sc.id = e2.source_id
          LEFT JOIN public.evidence se ON e2.source_type = 'evidence' AND se.id = e2.source_id
          LEFT JOIN public.workflows sw ON e2.source_type = 'workflow' AND sw.id = e2.source_id
          LEFT JOIN public.papers    sa ON e2.source_type = 'paper'    AND sa.id = e2.source_id
          LEFT JOIN public.frames       sf ON e2.source_type = 'frame'       AND sf.id = e2.source_id
          LEFT JOIN public.contexts     sx ON e2.source_type = 'context'     AND sx.id = e2.source_id
          LEFT JOIN public.perspectives sp ON e2.source_type = 'perspective' AND sp.id = e2.source_id
          LEFT JOIN public.communities  sm ON e2.source_type = 'community'   AND sm.id = e2.source_id
          LEFT JOIN (SELECT ag.id, ag.scope_group_id AS owner_group_id,
                            'group'::character varying(16) AS visibility
                       FROM public.agents ag WHERE ag.scope_group_id IS NOT NULL) sn
                 ON e2.source_type = 'agent' AND sn.id = e2.source_id
          LEFT JOIN public.claims   tc ON e2.target_type = 'claim'    AND tc.id = e2.target_id
          LEFT JOIN public.evidence te ON e2.target_type = 'evidence' AND te.id = e2.target_id
          LEFT JOIN public.workflows tw ON e2.target_type = 'workflow' AND tw.id = e2.target_id
          LEFT JOIN public.papers    ta ON e2.target_type = 'paper'    AND ta.id = e2.target_id
          LEFT JOIN public.frames       tf ON e2.target_type = 'frame'       AND tf.id = e2.target_id
          LEFT JOIN public.contexts     tx ON e2.target_type = 'context'     AND tx.id = e2.target_id
          LEFT JOIN public.perspectives tp ON e2.target_type = 'perspective' AND tp.id = e2.target_id
          LEFT JOIN public.communities  tm ON e2.target_type = 'community'   AND tm.id = e2.target_id
          LEFT JOIN (SELECT ag.id, ag.scope_group_id AS owner_group_id,
                            'group'::character varying(16) AS visibility
                       FROM public.agents ag WHERE ag.scope_group_id IS NOT NULL) tn
                 ON e2.target_type = 'agent' AND tn.id = e2.target_id
          CROSS JOIN LATERAL (
            SELECT COALESCE(sc.owner_group_id, se.owner_group_id, sw.owner_group_id,
                            sa.owner_group_id, sf.owner_group_id, sx.owner_group_id, sp.owner_group_id,
                            sm.owner_group_id, sn.owner_group_id,
                            '00000000-0000-0000-0000-000000000000'::uuid) AS g,
                   COALESCE(sc.visibility, se.visibility, sw.visibility,
                            sa.visibility, sf.visibility, sx.visibility, sp.visibility, sm.visibility,
                            sn.visibility,
                            'public'::character varying(16)) AS v) s
          CROSS JOIN LATERAL (
            SELECT COALESCE(tc.owner_group_id, te.owner_group_id, tw.owner_group_id,
                            ta.owner_group_id, tf.owner_group_id, tx.owner_group_id, tp.owner_group_id,
                            tm.owner_group_id, tn.owner_group_id,
                            '00000000-0000-0000-0000-000000000000'::uuid) AS g,
                   COALESCE(tc.visibility, te.visibility, tw.visibility,
                            ta.visibility, tf.visibility, tx.visibility, tp.visibility, tm.visibility,
                            tn.visibility,
                            'public'::character varying(16)) AS v) t
          ) mm
          CROSS JOIN LATERAL public.epigraph_edge_declared_meet(mm.dg, mm.dco, mm.v, mm.g, mm.co) d
      ) m
     WHERE e.id = m.id
       AND m.g IS NOT NULL
       AND m.v = 'group'
       AND NOT (e.visibility = 'group' AND m.v = 'public')
       AND (e.owner_group_id, e.visibility, e.co_owner_group_id)
           IS DISTINCT FROM (m.g, m.v, m.co);
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_propagate_tenancy() FROM PUBLIC;

-- ===================================================================
-- 5. OWNERSHIP (CREATE OR REPLACE keeps it; re-set regardless, as 258 does)
-- ===================================================================
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_node_tenancy(uuid, text) OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_propagate_tenancy() OWNER TO epigraph_maintenance';
    END IF;
END $$;
