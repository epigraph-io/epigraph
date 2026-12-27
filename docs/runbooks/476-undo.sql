-- ===================================================================
-- 476-undo.sql: take migration 476 (an author node follows its claims and
-- papers on publicize and share; the author merge, its revert and the
-- kept-distinct pairs) back out, in ONE transaction, on the migration
-- (superuser) DSN.
--
-- ROLL THE BINARY BACK FIRST: `get_agent` and `GET /api/v1/agents/:id` call
-- `epigraph_agent_merged_into`, and `find_agent` reads the merged rows' keys.
-- Then docs/runbooks/516-undo.sql (516's narrowing reads tables this one drops),
-- docs/runbooks/479-undo.sql (479's share calls functions this one drops)
-- and docs/runbooks/503-undo.sql (503 re-states four of them).
-- Then this undo, then those of 475 (it refuses while 476 stands, whose acts ask
-- 475's principal rule), 472, 470, 456, 455, 406 (whose undo drops the function
-- this one re-states), 405 and 368.
--
-- WHAT IT DOES:
--   * re-states 406's `epigraph_widen_act_papers` byte for byte (`CREATE OR
--     REPLACE` keeps its owner and ACL);
--   * drops the functions 476 added and the tables `agent_merges` and
--     `agent_kept_distinct`;
--   * REFUSES, changing nothing:
--       - while migration 516 is in place, that is while its
--         `epigraph_narrow_act_authors` is installed: run 516-undo.sql first;
--       - while migration 479 is in place, that is while its
--         `epigraph_share_lock_set` is installed, whatever `_sqlx_migrations`
--         says: run 479-undo.sql first. Where 479 was never applied, or is
--         undone, this one runs;
--       - while migration 503 is in place, that is while its
--         `epigraph_author_merge_reasons` is installed: run 503-undo.sql first;
--       - while an author merge is not reverted: its merged node would lose
--         its redirect and its revert record. Revert each, the latest first
--         (`SELECT epigraph_revert_agent_merge(id, 'rollback') FROM
--         agent_merges WHERE reverted_at IS NULL ORDER BY seq DESC`: the
--         merges of one act share `merged_at`), and read each report's
--         `edges_left` and `records_left`: what they need to be put right by
--         hand is in `agent_merges`, which this undo drops;
--       - while a pair is kept distinct: once 476 is applied again the next
--         act could join the two. If that is accepted, end the marks first
--         (`UPDATE agent_kept_distinct SET ended_at = now() WHERE ended_at IS
--         NULL`);
--       - unless `epigraph_widen_act_papers` holds 476's body (406's plus one
--         statement) or already 406's (a second run).
--
-- WHAT IT LEAVES: every node an act widened, as it stands; the rows and edges
-- a revert restored; the `author.*` security events; 476's `_sqlx_migrations`
-- row. Delete it as well if 476 is to be re-applied by `epigraph-migrate`:
--       DELETE FROM _sqlx_migrations WHERE version = 476;
-- AFTER IT: publicize and share leave author nodes in their group. Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE v_src text; v_live bigint := 0; v_kept bigint := 0;
BEGIN
    -- By name: 516's narrowing calls it, and it reads the tables dropped below.
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_proc p
                WHERE p.pronamespace = 'public'::regnamespace
                  AND p.proname = 'epigraph_narrow_act_authors') THEN
        RAISE EXCEPTION '476-undo: migration 516 is in place. Run 516-undo.sql first; nothing '
                        'was changed'
              USING ERRCODE = '55000';
    END IF;
    -- By name, whatever its arguments: 479's share calls it, and it calls two
    -- functions dropped below.
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_proc p
                WHERE p.pronamespace = 'public'::regnamespace
                  AND p.proname = 'epigraph_share_lock_set') THEN
        RAISE EXCEPTION '476-undo: migration 479 is in place. Run 479-undo.sql first; nothing '
                        'was changed'
              USING ERRCODE = '55000';
    END IF;
    -- By name as well: its function would stay behind, and with it four bodies
    -- that 503-undo.sql could no longer restore.
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_proc p
                WHERE p.pronamespace = 'public'::regnamespace
                  AND p.proname = 'epigraph_author_merge_reasons') THEN
        RAISE EXCEPTION '476-undo: migration 503 is in place. Run 503-undo.sql first; nothing '
                        'was changed'
              USING ERRCODE = '55000';
    END IF;
    IF to_regclass('public.agent_merges') IS NOT NULL THEN
        -- Before the counts: an act that is merging right now is waited for
        -- and counted.
        EXECUTE 'LOCK TABLE public.agent_merges, public.agent_kept_distinct '
                'IN ACCESS EXCLUSIVE MODE';
        EXECUTE 'SELECT count(*) FROM public.agent_merges WHERE reverted_at IS NULL' INTO v_live;
        EXECUTE 'SELECT count(*) FROM public.agent_kept_distinct WHERE ended_at IS NULL'
           INTO v_kept;
    END IF;
    IF v_live > 0 THEN
        RAISE EXCEPTION '476-undo: % author merge(s) are not reverted; revert them first '
                        '(epigraph_revert_agent_merge). Nothing was changed', v_live
            USING ERRCODE = '55000';
    END IF;
    IF v_kept > 0 THEN
        RAISE EXCEPTION '476-undo: % pair(s) of author nodes are kept distinct; end the marks '
                        'first. Nothing was changed', v_kept
            USING ERRCODE = '55000';
    END IF;
    SELECT p.prosrc INTO v_src FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure(
        'public.epigraph_widen_act_papers(uuid[], uuid[], uuid, text, text)');
    IF v_src IS NULL OR md5(replace(v_src, $frag$    -- 476: the author nodes of the act's claims and papers follow them.
    PERFORM public.epigraph_widen_act_authors(
        p_claims,
        v_widened || ARRAY(SELECT (x ->> 'merged_into')::uuid FROM jsonb_array_elements(v_merged) x),
        p_from, p_to_group, p_act, p_reason);
$frag$, '')) <> 'b3d09bdaa2877f37bcd445eb1f7eb615' THEN
        RAISE EXCEPTION '476-undo: epigraph_widen_act_papers is absent or was re-stated since '
                        '476; undo that first. Nothing was changed'
            USING ERRCODE = '55000';
    END IF;
END $$;

CREATE OR REPLACE FUNCTION public.epigraph_widen_act_papers(
    p_claims uuid[], p_from uuid[], p_to_group uuid, p_act text, p_reason text)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_principal uuid := public.epigraph_principal_id();
    v_public boolean := p_to_group IS NULL;
    r record;
    v_target uuid;
    v_meet_edges uuid[];
    v_rows bigint;
    v_rewritten bigint;
    v_edges bigint := 0;
    v_widened uuid[] := ARRAY[]::uuid[];
    v_kept jsonb := '[]'::jsonb;
    v_merged jsonb := '[]'::jsonb;
    v_tr record;
    v_moved jsonb;
    v_moved_ids uuid[];
    v_closed jsonb;
    v_copied uuid[];
    v_dis jsonb;
    v_audit uuid;
    v_merge uuid;
    v_mark jsonb;
BEGIN
    IF p_act IS NULL OR p_act NOT IN ('publicize', 'share')
       OR (p_act = 'publicize') <> v_public THEN
        RAISE EXCEPTION 'PTW01: epigraph_widen_act_papers: act % with target % is not a widening '
                        'act''s shape', p_act, p_to_group
            USING ERRCODE = '22023';
    END IF;
    IF p_claims IS NULL OR p_from IS NULL THEN
        RETURN;
    END IF;

    FOR r IN
        SELECT p.id, p.doi, p.owner_group_id, p.licence, p.title, p.journal,
               p.abstract_text, p.source_digest
          FROM public.papers p
         WHERE p.visibility::text = 'group'
           AND p.owner_group_id = ANY (p_from)
           AND EXISTS (SELECT 1 FROM public.edges e
                        WHERE e.source_type = 'paper' AND e.source_id = p.id
                          AND e.target_type = 'claim' AND e.target_id = ANY (p_claims))
         ORDER BY p.id
           FOR UPDATE OF p
    LOOP
        -- (a) Nothing the paper references stays narrower than the target.
        IF EXISTS (
            SELECT 1
              FROM public.edges e
              LEFT JOIN public.claims c
                     ON c.id = CASE WHEN e.source_type = 'paper' AND e.source_id = r.id
                                    THEN e.target_id ELSE e.source_id END
                    AND 'claim' = CASE WHEN e.source_type = 'paper' AND e.source_id = r.id
                                       THEN e.target_type ELSE e.source_type END
              LEFT JOIN public.evidence v
                     ON v.id = CASE WHEN e.source_type = 'paper' AND e.source_id = r.id
                                    THEN e.target_id ELSE e.source_id END
                    AND 'evidence' = CASE WHEN e.source_type = 'paper' AND e.source_id = r.id
                                          THEN e.target_type ELSE e.source_type END
              LEFT JOIN public.workflows w
                     ON w.id = CASE WHEN e.source_type = 'paper' AND e.source_id = r.id
                                    THEN e.target_id ELSE e.source_id END
                    AND 'workflow' = CASE WHEN e.source_type = 'paper' AND e.source_id = r.id
                                          THEN e.target_type ELSE e.source_type END
              LEFT JOIN public.papers o
                     ON o.id = CASE WHEN e.source_type = 'paper' AND e.source_id = r.id
                                    THEN e.target_id ELSE e.source_id END
                    AND 'paper' = CASE WHEN e.source_type = 'paper' AND e.source_id = r.id
                                       THEN e.target_type ELSE e.source_type END
                    AND o.id <> r.id
             WHERE ((e.source_type = 'paper' AND e.source_id = r.id)
                    OR (e.target_type = 'paper' AND e.target_id = r.id))
               AND COALESCE(c.visibility, v.visibility, w.visibility, o.visibility) IS NOT NULL
               AND NOT (COALESCE(c.visibility, v.visibility, w.visibility, o.visibility)::text
                            = 'public'
                        OR (NOT v_public
                            AND COALESCE(c.owner_group_id, v.owner_group_id, w.owner_group_id,
                                         o.owner_group_id) = p_to_group))) THEN
            v_kept := v_kept || jsonb_build_array(
                jsonb_build_object('paper_id', r.id, 'why', 'narrower_reference'));
            CONTINUE;
        END IF;

        -- (b) The target scope's row of the same document key.
        v_target := NULL;
        SELECT t.id INTO v_target
          FROM public.papers t
         WHERE t.doi = r.doi AND t.id <> r.id
           AND CASE WHEN v_public THEN t.visibility::text = 'public'
                    ELSE t.visibility::text = 'group' AND t.owner_group_id = p_to_group END
         FOR UPDATE;
        -- (b') A MERGE into the target scope's row, unless it may not run. A
        -- licensed row is never moved onto another key (255; 376's PKC06), so
        -- it is kept: an operator clears or matches the licence first.
        IF v_target IS NOT NULL AND r.licence IS NOT NULL THEN
            v_kept := v_kept || jsonb_build_array(
                jsonb_build_object('paper_id', r.id, 'why', 'licensed',
                                   'target_paper_id', v_target));
            CONTINUE;
        END IF;
        -- An edge between the two rows would become a self-edge (and its
        -- revert could not tell which end moved): kept, as merge-papers
        -- refuses it.
        IF v_target IS NOT NULL AND EXISTS (SELECT 1 FROM public.edges e
                                            WHERE (e.source_type = 'paper' AND e.source_id = r.id
                                                   AND e.target_type = 'paper'
                                                   AND e.target_id = v_target)
                                               OR (e.source_type = 'paper' AND e.source_id = v_target
                                                   AND e.target_type = 'paper'
                                                   AND e.target_id = r.id)) THEN
            v_kept := v_kept || jsonb_build_array(
                jsonb_build_object('paper_id', r.id, 'why', 'edge_to_target',
                                   'target_paper_id', v_target));
            CONTINUE;
        END IF;
        -- (c) The incident edges on their meet now, or declared (publicize's
        -- selection, over the paper's edges): re-met below once the paper,
        -- or the edges, moved.
        SELECT array_agg(m.id) INTO v_meet_edges
          FROM (
            SELECT e.id, e.visibility, e.owner_group_id, e.co_owner_group_id,
                   e.declared_owner_group_id AS dg,
                   COALESCE(s.v, 'public')::text AS sv,
                   COALESCE(s.g, '00000000-0000-0000-0000-000000000000'::uuid) AS sg,
                   COALESCE(t.v, 'public')::text AS tv,
                   COALESCE(t.g, '00000000-0000-0000-0000-000000000000'::uuid) AS tg,
                   CASE WHEN public.epigraph_edge_writer_scope(e.source_type, e.target_type)
                             AND EXISTS (SELECT 1 FROM public.groups wg
                                          WHERE wg.id = e.writer_group_id)
                        THEN e.writer_group_id END AS wg
              FROM public.edges e
              CROSS JOIN LATERAL public.epigraph_node_tenancy(e.source_id, e.source_type) s
              CROSS JOIN LATERAL public.epigraph_node_tenancy(e.target_id, e.target_type) t
             WHERE (e.source_type = 'paper' AND e.source_id = r.id)
                OR (e.target_type = 'paper' AND e.target_id = r.id)
          ) m
         WHERE m.dg IS NOT NULL
            OR (m.visibility::text, m.owner_group_id, m.co_owner_group_id) IS NOT DISTINCT FROM (
                 CASE WHEN m.sv = 'public' AND m.tv = 'public' THEN 'public' ELSE 'group' END,
                 CASE WHEN m.sv = 'public' AND m.tv = 'public'
                           THEN COALESCE(m.wg, '00000000-0000-0000-0000-000000000000'::uuid)
                      WHEN m.sv = 'public' THEN m.tg
                      ELSE m.sg END,
                 CASE WHEN m.sv = 'group' AND m.tv = 'group' AND m.sg <> m.tg
                           THEN m.tg ELSE NULL END);

        IF v_target IS NULL THEN
            -- (d) In place.
            -- The guard's per-row, per-transaction declaration (section 3).
            PERFORM pg_catalog.set_config('epigraph.paper_widening_act',
                                          pg_catalog.pg_current_xact_id()::text || ':'
                                              || r.id::text, true);
            IF v_public THEN
                UPDATE public.papers p SET visibility = 'public'
                 WHERE p.id = r.id AND p.visibility::text = 'group'
                   AND p.owner_group_id = r.owner_group_id;
            ELSE
                UPDATE public.papers p SET owner_group_id = p_to_group
                 WHERE p.id = r.id AND p.visibility::text = 'group'
                   AND p.owner_group_id = r.owner_group_id;
            END IF;
            GET DIAGNOSTICS v_rows = ROW_COUNT;
            PERFORM pg_catalog.set_config('epigraph.paper_widening_act', '', true);
            IF v_rows <> 1 THEN
                RAISE EXCEPTION 'PTW02: paper % changed while the % ran; nothing was changed, retry',
                                r.id, p_act
                    USING ERRCODE = '40001';
            END IF;
        ELSE
            -- (d') Merge: the moved edges first.
            SELECT x.title, x.journal, x.abstract_text, x.source_digest INTO v_tr
              FROM public.papers x WHERE x.id = v_target;
            -- Metadata disagreements are recorded on the survivor's merge
            -- record, never written onto it and never blocking.
            SELECT COALESCE(jsonb_object_agg(d.f, jsonb_build_object('survivor', d.sv,
                                                                     'merged', d.mv)),
                            '{}'::jsonb)
              INTO v_dis
              FROM (VALUES ('title', v_tr.title, r.title),
                           ('journal', v_tr.journal, r.journal),
                           ('abstract_text', v_tr.abstract_text, r.abstract_text),
                           ('source_digest', v_tr.source_digest, r.source_digest))
                   AS d(f, sv, mv)
             WHERE d.mv IS NOT NULL AND d.mv IS DISTINCT FROM d.sv;

            -- Every edge naming the merged row, as either end, any
            -- relationship, in force or retracted, is re-pointed to the
            -- survivor (the same edge row: 120/284's re-point trigger meets it
            -- with the survivor but never widens it, so (e) re-meets it),
            -- under the ingest declaration so each keeps its ingest marker:
            -- the assertion is still its principal's.
            PERFORM pg_catalog.set_config('epigraph.ingest_written_edge', 'on', true);
            WITH mv AS (
                UPDATE public.edges e
                   SET source_id = CASE WHEN e.source_type = 'paper' AND e.source_id = r.id
                                        THEN v_target ELSE e.source_id END,
                       target_id = CASE WHEN e.target_type = 'paper' AND e.target_id = r.id
                                        THEN v_target ELSE e.target_id END
                 WHERE (e.source_type = 'paper' AND e.source_id = r.id)
                    OR (e.target_type = 'paper' AND e.target_id = r.id)
                RETURNING e.id, e.relationship::text AS rel,
                          CASE WHEN e.source_type = 'paper' AND e.source_id = v_target
                                    AND e.target_type = 'paper' AND e.target_id = v_target
                               THEN 'both'
                               WHEN e.source_type = 'paper' AND e.source_id = v_target
                               THEN 'source' ELSE 'target' END AS end_
            )
            SELECT COALESCE(jsonb_agg(jsonb_build_object('edge_id', mv.id, 'end', mv.end_,
                                                         'relationship', mv.rel)
                                      ORDER BY mv.id), '[]'::jsonb),
                   COALESCE(array_agg(mv.id ORDER BY mv.id), ARRAY[]::uuid[])
              INTO v_moved, v_moved_ids
              FROM mv;
            PERFORM pg_catalog.set_config('epigraph.ingest_written_edge', '', true);
        END IF;

        -- (e) Re-meet (publicize's rule; a re-pointed edge's trigger never
        -- widens it, so the merge needs this too).
        IF v_meet_edges IS NOT NULL THEN
            WITH ep AS (
              SELECT e.id,
                     e.declared_owner_group_id AS dg, e.declared_co_owner_group_id AS dco,
                     COALESCE(s.v, 'public')::text AS sv,
                     COALESCE(s.g, '00000000-0000-0000-0000-000000000000'::uuid) AS sg,
                     COALESCE(t.v, 'public')::text AS tv,
                     COALESCE(t.g, '00000000-0000-0000-0000-000000000000'::uuid) AS tg,
                     CASE WHEN public.epigraph_edge_writer_scope(e.source_type, e.target_type)
                               AND EXISTS (SELECT 1 FROM public.groups wg
                                            WHERE wg.id = e.writer_group_id)
                          THEN e.writer_group_id END AS wg
                FROM public.edges e
                CROSS JOIN LATERAL public.epigraph_node_tenancy(e.source_id, e.source_type) s
                CROSS JOIN LATERAL public.epigraph_node_tenancy(e.target_id, e.target_type) t
               WHERE e.id = ANY (v_meet_edges)
               ORDER BY e.id
            ), meet AS (
              SELECT ep.id, ep.dg, ep.dco,
                     (CASE WHEN ep.sv = 'public' AND ep.tv = 'public'
                           THEN 'public' ELSE 'group' END)::varchar(16) AS v,
                     CASE WHEN ep.sv = 'public' AND ep.tv = 'public'
                               THEN COALESCE(ep.wg, '00000000-0000-0000-0000-000000000000'::uuid)
                          WHEN ep.sv = 'public' THEN ep.tg
                          ELSE ep.sg END AS g,
                     CASE WHEN ep.sv = 'group' AND ep.tv = 'group' AND ep.sg <> ep.tg
                               THEN ep.tg ELSE NULL END AS co
                FROM ep
            ), decided AS (
              SELECT m.id, d.v, d.g, d.co
                FROM meet m
                CROSS JOIN LATERAL public.epigraph_edge_declared_meet(m.dg, m.dco, m.v, m.g, m.co) d
            ), upd AS (
              UPDATE public.edges e
                 SET visibility = m.v, owner_group_id = m.g, co_owner_group_id = m.co
                FROM decided m
               WHERE m.id = e.id
                 AND m.g IS NOT NULL
                 AND (e.visibility, e.owner_group_id, e.co_owner_group_id)
                     IS DISTINCT FROM (m.v, m.g, m.co)
              RETURNING e.id
            )
            SELECT count(*) INTO v_rewritten FROM upd;
            v_edges := v_edges + v_rewritten;
        END IF;
        IF v_target IS NOT NULL THEN
            -- A moved edge that now states, in force, a fact the survivor
            -- already held in force (same ends, relationship, ingest
            -- principal and tenancy: merge-papers' parallel rule) is closed,
            -- so no fact is held twice; its window is recorded for the
            -- revert. Two principals' rows of one fact are not parallel: the
            -- document is still counted once (one paper).
            WITH par AS (
                SELECT m.id, m.valid_to AS prior
                  FROM public.edges m
                 WHERE m.id = ANY (v_moved_ids)
                   AND (m.valid_to IS NULL OR m.valid_to > now())
                   AND EXISTS (
                       SELECT 1 FROM public.edges c
                        WHERE NOT (c.id = ANY (v_moved_ids))
                          AND c.relationship = m.relationship
                          AND (c.valid_to IS NULL OR c.valid_to > now())
                          AND c.source_id = m.source_id AND c.source_type = m.source_type
                          AND c.target_id = m.target_id AND c.target_type = m.target_type
                          AND COALESCE(c.properties -> 'ingest_written' ->> 'by',
                                       (SELECT min(substr(l, 28)) FROM unnest(c.labels) l
                                         WHERE l LIKE 'epigraph:ingest_written_by:%'))
                              IS NOT DISTINCT FROM
                              COALESCE(m.properties -> 'ingest_written' ->> 'by',
                                       (SELECT min(substr(l, 28)) FROM unnest(m.labels) l
                                         WHERE l LIKE 'epigraph:ingest_written_by:%'))
                          AND (c.properties ->> 'ingested_by')
                              IS NOT DISTINCT FROM (m.properties ->> 'ingested_by')
                          AND c.visibility = m.visibility
                          AND c.owner_group_id IS NOT DISTINCT FROM m.owner_group_id
                          AND c.co_owner_group_id IS NOT DISTINCT FROM m.co_owner_group_id)
                 ORDER BY m.id
                   FOR UPDATE
            ), cl AS (
                UPDATE public.edges e SET valid_to = now()
                  FROM par WHERE e.id = par.id
                RETURNING e.id, par.prior, e.valid_to
            )
            SELECT COALESCE(jsonb_object_agg(cl.id::text,
                                             jsonb_build_object('prior_valid_to', cl.prior,
                                                                'valid_to', cl.valid_to)),
                            '{}'::jsonb)
              INTO v_closed
              FROM cl;

            -- Every ingest's provenance: each principal's ingest record is
            -- copied onto the survivor unless the survivor has one of that
            -- principal (its own wins), as merge-papers does.
            WITH ins AS (
                INSERT INTO public.paper_ingest_records
                    (paper_id, ingested_by, human_id, prompt_snapshot_id, snapshot_started_at,
                     workflow_id, tool, ingested_at)
                SELECT v_target, d.ingested_by, d.human_id, d.prompt_snapshot_id,
                       d.snapshot_started_at, d.workflow_id, d.tool, d.ingested_at
                  FROM public.paper_ingest_records d WHERE d.paper_id = r.id
                ON CONFLICT DO NOTHING
                RETURNING ingested_by
            )
            SELECT COALESCE(array_agg(ins.ingested_by ORDER BY ins.ingested_by),
                            ARRAY[]::uuid[])
              INTO v_copied FROM ins;

            -- The merged row is RETIRED, not deleted: re-keyed through 376's
            -- audited definer, so no lookup of the document's key reaches it
            -- and a later private ingest of the document by its group gets a
            -- row of its own. Its merge record is the redirect (section 6).
            -- 376's definer clears the row's unresolved-key mark with the
            -- re-key; the record keeps it for the revert.
            v_mark := NULL;
            SELECT jsonb_build_object('marked_at', u.marked_at, 'audit_id', u.audit_id)
              INTO v_mark
              FROM public.paper_key_unresolved u WHERE u.paper_id = r.id;
            v_audit := public.epigraph_correct_paper_doi(
                r.id, 'urn:epigraph:merged:' || r.id::text,
                'paper widening (' || p_act || '): merged into paper ' || v_target::text
                || ': ' || p_reason);

            INSERT INTO public.paper_merges
                (act, merged_paper_id, merged_into, old_doi, retired_doi, from_group_id,
                 to_group_id, principal_id, reason, moved_edges, closed_edges,
                 records_copied, disagreements, correction_audit_id, unresolved_mark)
            VALUES (p_act, r.id, v_target, r.doi, 'urn:epigraph:merged:' || r.id::text,
                    r.owner_group_id, p_to_group, v_principal, p_reason, v_moved, v_closed,
                    v_copied, v_dis, v_audit, v_mark)
            RETURNING id INTO v_merge;

            v_edges := v_edges + cardinality(v_moved_ids);
            v_merged := v_merged || jsonb_build_array(
                jsonb_build_object('paper_id', r.id, 'merged_into', v_target,
                                   'merge_id', v_merge, 'edges_moved', cardinality(v_moved_ids),
                                   'edges_closed', (SELECT count(*) FROM jsonb_object_keys(v_closed)),
                                   'records_copied', cardinality(v_copied),
                                   'disagreements', (SELECT COALESCE(jsonb_agg(k ORDER BY k), '[]'::jsonb)
                                                       FROM jsonb_object_keys(v_dis) k)));
        ELSE
            v_widened := v_widened || r.id;
        END IF;
    END LOOP;

    IF cardinality(v_widened) > 0 OR jsonb_array_length(v_kept) > 0
       OR jsonb_array_length(v_merged) > 0 THEN
        INSERT INTO public.security_events (event_type, agent_id, success, details)
        VALUES ('paper.widened', v_principal, true,
                jsonb_build_object('act', p_act,
                                   'claim_ids', to_jsonb(p_claims),
                                   'from_group_ids', to_jsonb(p_from),
                                   'to_group_id', p_to_group,
                                   'reason', p_reason,
                                   'papers_widened', to_jsonb(v_widened),
                                   'papers_merged', v_merged,
                                   'papers_kept', v_kept,
                                   'edges_rewritten', v_edges,
                                   'migration', 406,
                                   'session_user', session_user::text));
    END IF;
END $$;

DROP FUNCTION IF EXISTS public.epigraph_author_widening_candidates(uuid[], uuid[], uuid[]);
DROP FUNCTION IF EXISTS public.epigraph_author_edge_read(text, uuid, uuid, uuid[]);
DROP FUNCTION IF EXISTS public.epigraph_author_credit_names();
DROP FUNCTION IF EXISTS public.epigraph_author_narrower_reference(uuid, uuid, uuid[]);
DROP FUNCTION IF EXISTS public.epigraph_author_name_key(text);
DROP FUNCTION IF EXISTS public.epigraph_author_name_matches(uuid[], uuid);
DROP FUNCTION IF EXISTS public.epigraph_author_recorded_orcids(uuid, uuid[]);
DROP FUNCTION IF EXISTS public.epigraph_author_orcid_nodes(text[], uuid, uuid[]);
DROP FUNCTION IF EXISTS public.epigraph_author_hold(uuid, uuid[]);
DROP FUNCTION IF EXISTS public.epigraph_author_is_replaced(uuid, uuid[]);
DROP FUNCTION IF EXISTS public.epigraph_agent_absorbed(uuid);
DROP FUNCTION IF EXISTS public.epigraph_agents_kept_distinct(uuid, uuid);
DROP FUNCTION IF EXISTS public.epigraph_author_edges_was(uuid[]);
DROP FUNCTION IF EXISTS public.epigraph_author_edge_opens(text, uuid, uuid, text, uuid, uuid);
DROP FUNCTION IF EXISTS public.epigraph_author_edges_settle(jsonb, uuid, uuid[]);
DROP FUNCTION IF EXISTS public.epigraph_author_declared_without_room(uuid, uuid);
DROP FUNCTION IF EXISTS public.epigraph_author_edge_ends_exist(uuid);
DROP FUNCTION IF EXISTS public.epigraph_author_set_scope(uuid, uuid, bytea, jsonb);
DROP FUNCTION IF EXISTS public.epigraph_author_move_edges(uuid, uuid, text, jsonb);
DROP FUNCTION IF EXISTS public.epigraph_author_follow_merge(uuid, text, jsonb);
DROP FUNCTION IF EXISTS public.epigraph_author_record_replay(uuid, jsonb, uuid);
DROP FUNCTION IF EXISTS public.epigraph_merge_author_node(uuid, uuid, text, text, text, uuid, text, jsonb);
DROP FUNCTION IF EXISTS public.epigraph_widen_act_authors(uuid[], uuid[], uuid[], uuid, text, text);
DROP FUNCTION IF EXISTS public.epigraph_agent_merged_into(uuid);
DROP FUNCTION IF EXISTS public.epigraph_merge_authors(uuid, uuid, text);
DROP FUNCTION IF EXISTS public.epigraph_revert_agent_merge(uuid, text);
DROP TABLE IF EXISTS public.agent_kept_distinct;
DROP TABLE IF EXISTS public.agent_merges;

COMMIT;
