-- 546: a link takes the audience of both its ends when one of them moves, and a
-- publish makes a link public only for the group that states it.
--
-- ===================================================================
-- 1. AN ANALYSIS AT THE END OF A LINK
-- ===================================================================
--
-- `epigraph_propagate_tenancy` re-meets the links of a claim whose owner or
-- visibility changed. It now reads the pair of an `analysis` end (472), of an
-- `experiment` end and of an `experiment_result` end (426), as the write-time
-- stamp does (`epigraph_node_tenancy`). It also re-meets the links of every
-- analysis that concludes on a changed claim, of every experiment whose
-- hypothesis the claim is, and of those experiments' results: each follows the
-- claim, so its links to anything else follow it.
--
-- The statement still only narrows (`m.v = 'group'`, 120), and a declared link
-- keeps 284's rule. Those rows have their new pair by then: 472's and 426's
-- follows are row triggers, and this is a statement trigger. Locks: the rows
-- are locked by those follows, before any link, as before.
--
-- A move back to public is a publish's or a revert's work, not this trigger's;
-- a revert re-meets the links of the same rows
-- (`PrivatizationRepository::give_back_boundary_meet_conn`).
--
-- ===================================================================
-- 2. A PUBLISH AND THE GROUP THAT STATES THE LINK
-- ===================================================================
--
-- A public link from a claim or a workflow belongs to the group of its source
-- (413, 482), and only that group's writers may state one (482's `LNK01`). A
-- publish of the TARGET can also make such a link public. The trigger
-- `edges_tenancy_source_link_hold` asks the same authority there: the link
-- becomes public when the person who publishes, or the person who stated it
-- (`writer_group_id`), writes for the source's group now. Otherwise it keeps the
-- private tuple it had, and the publish goes through.
--
-- It speaks only where an UPDATE sets `visibility` from 'group' to 'public' on a
-- link with no declaration, in a session with a principal. A session without one
-- (an operator's repair) is not asked. A privatization plan's job has none
-- either and asks for itself: its revert makes such a link public when that plan
-- found it public, or found it kept private by another plan that had, or when
-- the group that owns the link has published its other end since, or when the
-- group that would own it is the plan's own target group or the personal
-- group of whoever stated it
-- (`PrivatizationRepository::give_back_boundary_meet_conn`). "Writes for" is a
-- live writer or admin membership, or, for an agent, its live human operator's
-- in a team (392's rule, which `LNK01` accepts too). While 370's agent scopes are
-- armed, an agent writes for a group, by either way, only with a live declared
-- `edge_write` scope there, the class `edges_agent_scope_door` charges every
-- link an agent writes; a registered human and a catalogued role node are not
-- asked, as in 370. A link with no recorded writer stays private unless the
-- person who publishes writes for the source.
--
-- NAMED to run after `edges_tenancy` and after any `edges_tenancy_no_*` trigger:
-- those decide or refuse what an update stores, this one then holds it.
-- `epigraph_publicize_claims` is NOT re-stated.
--
-- ===================================================================
-- 3. DEPLOY AND UNDO
-- ===================================================================
--
-- After 491 and 482. No order against the binaries. No row is changed. CREATE
-- TRIGGER takes SHARE ROW EXCLUSIVE on `edges` until the commit: link writers
-- wait, readers do not. PRECONDITION: the live `epigraph_propagate_tenancy` is
-- 491's (md5 of prosrc), else 55000 and nothing is changed.
--
-- Undo: `docs/runbooks/546-undo.sql`, before `491-undo.sql`, `482-undo.sql`,
-- `472-undo.sql`, `426-undo.sql` and `356-undo.sql`.

SET LOCAL lock_timeout = '3s';

DO $$
DECLARE v_got text;
BEGIN
    SELECT md5(p.prosrc) INTO v_got FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_propagate_tenancy()');
    IF v_got IS NULL OR NOT (v_got = ANY (ARRAY['a1d8a5816a421a3fcebd213220fb4826'])) THEN
        RAISE EXCEPTION '546: epigraph_propagate_tenancy (prosrc md5 %) is not '
                        '491''s body: a re-statement was applied in between. Re-base 546 on it; '
                        'nothing was changed', COALESCE(v_got, '(absent)')
              USING ERRCODE = '55000';
    END IF;
END $$;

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
    -- 546: so is an `analysis`, `experiment` or `experiment_result` endpoint
    -- (472's and 426's columns), and the edges of an analysis that concludes
    -- on a changed claim, of an experiment whose hypothesis it is, and of that
    -- experiment's results are met too: the row triggers have already given
    -- each of them its new pair.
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
                  JOIN changed ch ON x.target_id = ch.id AND x.target_type = 'claim'
                UNION
                SELECT x.id, x.source_id, x.source_type, x.target_id, x.target_type,
                       x.declared_owner_group_id AS dg, x.declared_co_owner_group_id AS dco
                  FROM changed ch
                  JOIN public.analyses an ON an.concluded_claim_ids @> ARRAY[ch.id]
                  JOIN public.edges x ON x.source_id = an.id AND x.source_type = 'analysis'
                UNION
                SELECT x.id, x.source_id, x.source_type, x.target_id, x.target_type,
                       x.declared_owner_group_id AS dg, x.declared_co_owner_group_id AS dco
                  FROM changed ch
                  JOIN public.analyses an ON an.concluded_claim_ids @> ARRAY[ch.id]
                  JOIN public.edges x ON x.target_id = an.id AND x.target_type = 'analysis'
                UNION
                SELECT x.id, x.source_id, x.source_type, x.target_id, x.target_type,
                       x.declared_owner_group_id AS dg, x.declared_co_owner_group_id AS dco
                  FROM changed ch
                  JOIN public.experiments ex ON ex.hypothesis_id = ch.id
                  JOIN public.edges x ON x.source_id = ex.id AND x.source_type = 'experiment'
                UNION
                SELECT x.id, x.source_id, x.source_type, x.target_id, x.target_type,
                       x.declared_owner_group_id AS dg, x.declared_co_owner_group_id AS dco
                  FROM changed ch
                  JOIN public.experiments ex ON ex.hypothesis_id = ch.id
                  JOIN public.edges x ON x.target_id = ex.id AND x.target_type = 'experiment'
                UNION
                SELECT x.id, x.source_id, x.source_type, x.target_id, x.target_type,
                       x.declared_owner_group_id AS dg, x.declared_co_owner_group_id AS dco
                  FROM changed ch
                  JOIN public.experiments ex ON ex.hypothesis_id = ch.id
                  JOIN public.experiment_results er ON er.experiment_id = ex.id
                  JOIN public.edges x ON x.source_id = er.id AND x.source_type = 'experiment_result'
                UNION
                SELECT x.id, x.source_id, x.source_type, x.target_id, x.target_type,
                       x.declared_owner_group_id AS dg, x.declared_co_owner_group_id AS dco
                  FROM changed ch
                  JOIN public.experiments ex ON ex.hypothesis_id = ch.id
                  JOIN public.experiment_results er ON er.experiment_id = ex.id
                  JOIN public.edges x ON x.target_id = er.id AND x.target_type = 'experiment_result') e2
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
          LEFT JOIN public.analyses sy ON e2.source_type = 'analysis' AND sy.id = e2.source_id
          LEFT JOIN public.experiments sq ON e2.source_type = 'experiment' AND sq.id = e2.source_id
          LEFT JOIN public.experiment_results sk
                 ON e2.source_type = 'experiment_result' AND sk.id = e2.source_id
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
          LEFT JOIN public.analyses ty ON e2.target_type = 'analysis' AND ty.id = e2.target_id
          LEFT JOIN public.experiments tq ON e2.target_type = 'experiment' AND tq.id = e2.target_id
          LEFT JOIN public.experiment_results tk
                 ON e2.target_type = 'experiment_result' AND tk.id = e2.target_id
          CROSS JOIN LATERAL (
            SELECT COALESCE(sc.owner_group_id, se.owner_group_id, sw.owner_group_id,
                            sa.owner_group_id, sf.owner_group_id, sx.owner_group_id, sp.owner_group_id,
                            sm.owner_group_id, sn.owner_group_id, sy.owner_group_id,
                            sq.owner_group_id, sk.owner_group_id,
                            '00000000-0000-0000-0000-000000000000'::uuid) AS g,
                   COALESCE(sc.visibility, se.visibility, sw.visibility,
                            sa.visibility, sf.visibility, sx.visibility, sp.visibility, sm.visibility,
                            sn.visibility, sy.visibility, sq.visibility, sk.visibility,
                            'public'::character varying(16)) AS v) s
          CROSS JOIN LATERAL (
            SELECT COALESCE(tc.owner_group_id, te.owner_group_id, tw.owner_group_id,
                            ta.owner_group_id, tf.owner_group_id, tx.owner_group_id, tp.owner_group_id,
                            tm.owner_group_id, tn.owner_group_id, ty.owner_group_id,
                            tq.owner_group_id, tk.owner_group_id,
                            '00000000-0000-0000-0000-000000000000'::uuid) AS g,
                   COALESCE(tc.visibility, te.visibility, tw.visibility,
                            ta.visibility, tf.visibility, tx.visibility, tp.visibility, tm.visibility,
                            tn.visibility, ty.visibility, tq.visibility, tk.visibility,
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

CREATE FUNCTION public.epigraph_edges_source_link_hold() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_actor uuid := public.epigraph_principal_id();
BEGIN
    -- A maintenance act names no principal and answers for itself.
    IF v_actor IS NULL
       OR NEW.owner_group_id = '00000000-0000-0000-0000-000000000000'::uuid THEN
        RETURN NEW;
    END IF;
    -- The actor, or whoever stated the link (`writer_group_id` is a personal
    -- group: the person's own), writes for the group that would own it: by a
    -- live membership, or as an agent whose live human operator writes that team
    -- (392's conditions; its own function answers for the session alone). While
    -- 370's switch is armed an agent also needs its declared scope there, however
    -- it reaches the group (370's conditions; its own function raises).
    IF EXISTS (
        SELECT 1
          FROM (SELECT v_actor AS id
                UNION
                SELECT g.created_by_agent_id FROM public.groups g
                 WHERE g.id = NEW.writer_group_id AND g.kind = 'personal') p
         WHERE (NOT COALESCE((SELECT a.armed FROM public.agent_scope_arming a
                               WHERE a.singleton), false)
                OR public.epigraph_is_human_operator(p.id)
                OR EXISTS (SELECT 1 FROM public.platform_roles r WHERE r.role_node_id = p.id)
                OR (pg_catalog.current_setting('transaction_isolation') = 'read committed'
                    AND EXISTS (SELECT 1 FROM public.agent_scopes s
                                 WHERE s.agent_id = p.id AND s.group_id = NEW.owner_group_id
                                   AND s.action_class = 'edge_write'
                                   AND s.revoked_at IS NULL
                                   AND s.valid_from <= pg_catalog.clock_timestamp()
                                   AND (s.valid_to IS NULL
                                        OR pg_catalog.clock_timestamp() < s.valid_to))))
           AND (EXISTS (SELECT 1 FROM public.epigraph_live_memberships_unbound(p.id) m
                         WHERE m.group_id = NEW.owner_group_id AND m.role IN ('writer', 'admin'))
            OR EXISTS (SELECT 1 FROM public.operator_links l
                         JOIN public.groups t ON t.id = NEW.owner_group_id
                        WHERE l.agent_id = p.id AND NOT l.retired
                          AND l.operator_id IS DISTINCT FROM l.agent_id
                          AND t.kind IN ('team', 'community') AND t.status = 'active'
                          AND pg_catalog.current_setting('transaction_isolation')
                              = 'read committed'
                          AND public.epigraph_is_human_operator(l.operator_id)
                          AND NOT public.epigraph_is_human_operator(l.agent_id)
                          AND public.epigraph_operator_writes_group(l.operator_id, t.id)))) THEN
        RETURN NEW;
    END IF;
    NEW.visibility        := OLD.visibility;
    NEW.owner_group_id    := OLD.owner_group_id;
    NEW.co_owner_group_id := OLD.co_owner_group_id;
    -- Nothing else was asked for: the row is not written, and an act that
    -- counts what it wrote does not count it.
    IF NEW IS NOT DISTINCT FROM OLD THEN
        RETURN NULL;
    END IF;
    RETURN NEW;
END $$;
COMMENT ON FUNCTION public.epigraph_edges_source_link_hold() IS
    'Migration 546: a publish makes a link public only when its actor or the person who stated '
    'the link writes for the group of the link''s source; otherwise the link stays as it was.';

REVOKE EXECUTE ON FUNCTION public.epigraph_propagate_tenancy() FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.epigraph_edges_source_link_hold() FROM PUBLIC;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_propagate_tenancy() '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_edges_source_link_hold() '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the functions of 546 stay '
                     'owned by the migration runner.';
    END IF;
END $$;

CREATE TRIGGER edges_tenancy_source_link_hold
    BEFORE UPDATE OF visibility ON public.edges
    FOR EACH ROW
    WHEN (OLD.visibility = 'group' AND NEW.visibility = 'public'
          AND OLD.declared_owner_group_id IS NULL
          AND NEW.source_type IN ('claim', 'workflow')
          AND NEW.target_type IN ('claim', 'workflow'))
    EXECUTE FUNCTION public.epigraph_edges_source_link_hold();
