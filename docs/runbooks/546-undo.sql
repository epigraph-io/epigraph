-- Undo migration 546 (links_follow_both_ends): put 491's
-- `epigraph_propagate_tenancy` back, and drop the trigger
-- `edges_tenancy_source_link_hold` with its function, and the table
-- `plan_kept_links`.
--
-- READ FIRST: the database then re-meets a moved claim's links without reading an
-- analysis, experiment or result at their other end, and a publish decides on
-- its own which links become public. No link changes: one that 546 narrowed, held
-- or kept private stays so.
--
-- STEPS, in this order:
--   1. Stop the API, the MCP servers and every other writer. Keep the
--      `epigraph-operator` and `drain_jobs` built with 546, and apply no plan.
--   2. With those two, revert the plans whose links are in `plan_kept_links`
--      (`epigraph-operator privatization revert`, then `drain_jobs`). An older
--      build does not read the table: its revert does not give those links back.
--   3. Look at the rows that are left. A row stays when another plan still holds
--      an end of its link, when the link was decided about since, or when a build
--      from before this file's check moved one claim by two plans. Note `origin`:
--      only this table says what the link was.
--   4. Run the undos, newest first: `547-undo.sql`, this file, then those of 545
--      and 544 where they are in. While the table has a row this file REFUSES
--      (55000, nothing changed) and names the plans that still hold the links.
--      For rows that cannot be cleared, set
--      `epigraph.undo_546_drop_kept_links = 'on'` in the session: that is the
--      operator's decision to leave those links as narrow as they are.
--   5. Install the older binaries and start them. One built with 546 cannot run a
--      privatization job without the table (nothing is moved).
--
-- ORDER: before `491-undo.sql`, `482-undo.sql`, `472-undo.sql` and
-- `426-undo.sql` (546's propagation reads the columns the last two drop), and
-- before `356-undo.sql` (546's trigger reads its tables). No order against
-- `547-undo.sql`, `545-undo.sql`, `544-undo.sql`, `542-undo.sql` or
-- `541-undo.sql`: none of them shares a function or a trigger with 546.
--
-- Run on the migration (superuser) DSN, in one transaction. Idempotent. CREATE OR
-- REPLACE keeps the owner, the grants and the trigger on `claims`. 546's
-- `_sqlx_migrations` row stays; re-introducing the change is a NEW migration.
--
-- PRECONDITION: the bodies are 546's (or already undone), else 55000 and nothing
-- is changed.
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE v_got text;
BEGIN
    SELECT md5(p.prosrc) INTO v_got FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_propagate_tenancy()');
    IF v_got IS NULL OR NOT (v_got = ANY (ARRAY['0593db6f8fed5aea43c041e2206408f8', 'a1d8a5816a421a3fcebd213220fb4826'])) THEN
        RAISE EXCEPTION '546-undo: epigraph_propagate_tenancy (prosrc md5 %) is neither '
                        '546''s body nor 491''s: a later migration re-stated it. Undo that migration first; '
                        'nothing was changed', COALESCE(v_got, '(absent)')
              USING ERRCODE = '55000';
    END IF;
END $$;

DO $$
DECLARE v_got text;
BEGIN
    SELECT md5(p.prosrc) INTO v_got FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_edges_source_link_hold()');
    IF v_got IS NOT NULL AND v_got <> '780f42a69553a647234d0c91e3813d57' THEN
        RAISE EXCEPTION '546-undo: epigraph_edges_source_link_hold (prosrc md5 %) is not '
                        '546''s body: a later migration re-stated it. Undo that migration first; '
                        'nothing was changed', v_got
              USING ERRCODE = '55000';
    END IF;
END $$;

-- The rows are counted under the lock the DROPs below take anyway, `edges` first as
-- a plan's job takes them, so no job adds one in between.
DO $$
DECLARE n bigint; plans text;
BEGIN
    IF to_regclass('public.plan_kept_links') IS NULL THEN
        RETURN;
    END IF;
    LOCK TABLE public.edges, public.plan_kept_links IN ACCESS EXCLUSIVE MODE;
    SELECT count(*) INTO n FROM public.plan_kept_links;
    IF n = 0 OR COALESCE(current_setting('epigraph.undo_546_drop_kept_links', true), '') = 'on' THEN
        RETURN;
    END IF;
    -- A plan holds a link by a claim at its end, or one its end follows.
    WITH node AS (
        SELECT v.id, v.ty FROM public.plan_kept_links k
          JOIN public.edges e ON e.id = k.edge_id
         CROSS JOIN LATERAL (VALUES (e.source_id, e.source_type), (e.target_id, e.target_type)) v(id, ty)
    ), claim AS (
        SELECT node.id FROM node WHERE node.ty = 'claim'
        UNION SELECT h.hypothesis_id FROM node JOIN public.experiments h ON h.id = node.id
        UNION SELECT h.hypothesis_id FROM node
                JOIN public.experiment_results r ON r.id = node.id
                JOIN public.experiments h ON h.id = r.experiment_id
        UNION SELECT unnest(a.concluded_claim_ids) FROM node
                JOIN public.analyses a ON a.id = node.id
        UNION SELECT x.target_id FROM node
                JOIN public.edges x ON x.source_id = node.id AND x.source_type = 'workflow'
                                   AND x.target_type = 'claim' AND x.relationship = 'executes'
    )
    SELECT string_agg(DISTINCT i.plan_id::text, ', ') INTO plans
      FROM public.privatization_plan_items i
      JOIN claim ON claim.id = i.entity_id
     WHERE i.kind = 'claim' AND i.state = 'applied';
    RAISE EXCEPTION '546-undo: plan_kept_links has % row(s), and this file drops the only record of '
                    'what those links were. %. Nothing was changed. For rows that cannot be cleared, '
                    'note them and set epigraph.undo_546_drop_kept_links = ''on'' in this session.',
                    n, COALESCE('Revert these plans first, with the binaries built with 546: ' || plans,
                                'No applied plan holds one of them')
          USING ERRCODE = '55000';
END $$;

DROP TRIGGER IF EXISTS edges_tenancy_source_link_hold ON public.edges;
DROP FUNCTION IF EXISTS public.epigraph_edges_source_link_hold();
DROP TABLE IF EXISTS public.plan_kept_links;

CREATE OR REPLACE FUNCTION public.epigraph_propagate_tenancy() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE t text; expected bigint; actual bigint; pin_skip text;
        derived text[] := ARRAY[
          'triples','entity_mentions','claim_versions','mass_functions',
          'ds_combined_beliefs','ds_bayesian_divergence','claim_frames',
          'evidence',
          'challenges','reasoning_traces','experiment_triples',
          'experiment_entity_mentions','claim_clusters','claim_cluster_membership',
          'claim_neighborhood_membership','claim_signature_revocations',
          'claim_embeddings'];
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
          'SELECT count(*) FROM public.%I d JOIN changed ch ON ch.id = d.claim_id
             WHERE (d.owner_group_id, d.visibility)
                   IS DISTINCT FROM (ch.owner_group_id, ch.visibility)', t) || pin_skip
          INTO expected;
        EXECUTE format(
          'UPDATE public.%I d SET owner_group_id = ch.owner_group_id, visibility = ch.visibility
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
          'SELECT count(*) FROM public.%I d JOIN changed ch ON ch.id = d.claim_id
             WHERE d.writer_owned
               AND ch.visibility IS DISTINCT FROM ''public''', t)
          INTO expected;
        IF expected > 0 THEN
            EXECUTE format(
              'UPDATE public.%I d SET owner_group_id = ch.owner_group_id,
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

COMMIT;
