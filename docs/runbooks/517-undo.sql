-- ===================================================================
-- 517-undo.sql: take migration 517 (a person may merge two public author records of
-- one ORCID; a merge of two paper records takes a reason code) back out, in ONE
-- transaction, on the migration (superuser) DSN.
--
-- WHAT IT DOES: re-states the bodies of 503, 476 and 406 byte for byte (`CREATE OR
-- REPLACE` keeps their owners and grants), drops `epigraph_paper_merge_reasons` and
-- `agent_merges_public_check`, and sets the three columns of `agent_merges` NOT NULL
-- again. AFTER IT a public author record cannot be merged away, and a paper merge and
-- its undo take a text, and the undo of an author merge is 503's again.
--
-- PRECONDITIONS, else 55000 and nothing is changed:
--   * each of the five bodies is 517's or already the one below it (a second run);
--   * no merge of a public author record stands. The function below cannot undo one:
--       SELECT id FROM agent_merges WHERE from_group_id IS NULL AND reverted_at IS NULL;
--     undo each first, on the maintenance DSN:
--       SELECT epigraph_revert_agent_merge('<id>', 'rollback');
--
-- ORDER: before docs/runbooks/503-undo.sql, which refuses the bodies of 517, and so
-- before 476's and 406's. No binary has to be rolled back: `merge-papers` keeps asking
-- for a code, which is a text to the database.
--
-- WHAT IT LEAVES: every row, and 517's `_sqlx_migrations` row. The record of a public
-- merge that was undone is the audit and stays; while there is one, the three columns
-- stay nullable (a NOTICE says so). Re-introducing the change is a NEW migration, or
-- delete that row first:
--       DELETE FROM _sqlx_migrations WHERE version = 517;
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    r       record;
    v_found text;
BEGIN
    FOR r IN SELECT * FROM (VALUES
        ('public.epigraph_merge_author_node(uuid, uuid, text, text, text, uuid, text, jsonb)',
         '5b377d3b437a1bda7a1cf6015eb2a0c4', '86e233412c8b93b482580dfec81421ad'),
        ('public.epigraph_merge_authors(uuid, uuid, text)',
         '2dff324bbe7baab5263d7ba7f4e5eb5b', '0c5f2b04c38e4284c54f425cb2ead5fd'),
        ('public.epigraph_revert_agent_merge(uuid, text)',
         'ed4c3c7ed50f6351ab2d56a3be1aea35', '29621a86b9a1b437a265bdd0f073f564'),
        ('public.epigraph_widen_act_papers(uuid[], uuid[], uuid, text, text)',
         '41ecbb1c9b4e4d78c384e40bf386e40d', '4a64714ea1e231b9855d07d8334800d3'),
        ('public.epigraph_revert_paper_merge(uuid, text)',
         '86344421a059f802c26a841ca5da19a8', '6d1de5a17c92eb45ef0946bf76313388'))
        AS t(sig, md5, md5_before)
    LOOP
        SELECT pg_catalog.md5(p.prosrc) INTO v_found FROM pg_catalog.pg_proc p
         WHERE p.oid = pg_catalog.to_regprocedure(r.sig);
        IF v_found IS NULL OR v_found NOT IN (r.md5, r.md5_before) THEN
            RAISE EXCEPTION '517-undo: % is neither 517''s body nor the one below it; found '
                            'md5 %. Nothing was changed',
                            r.sig, COALESCE(v_found, '(absent)')
                USING ERRCODE = '55000';
        END IF;
    END LOOP;
    -- Against a merge that is being made or undone.
    LOCK TABLE public.agent_merges IN ACCESS EXCLUSIVE MODE;
    IF EXISTS (SELECT 1 FROM public.agent_merges m
                WHERE m.from_group_id IS NULL AND m.reverted_at IS NULL) THEN
        RAISE EXCEPTION '517-undo: a merge of a public author record stands. Undo it with '
                        'epigraph_revert_agent_merge first; nothing was changed'
            USING ERRCODE = '55000';
    END IF;
END $$;

-- 503's body.
CREATE OR REPLACE FUNCTION public.epigraph_merge_author_node(
    p_merged uuid, p_into uuid, p_act text, p_basis text, p_orcid text, p_to_group uuid,
    p_reason text, p_seen jsonb)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_principal uuid := public.epigraph_principal_id();
    v_from uuid;
    v_key bytea;
    v_retired bytea := sha256(convert_to('epigraph:merged-author:' || p_merged::text, 'UTF8'));
    v_edges jsonb;
    v_links jsonb := '[]'::jsonb;
    v_dis jsonb;
    v_link record;
    v_human uuid;
    v_new uuid;
    v_merge uuid;
BEGIN
    SELECT a.scope_group_id, a.scoped_name_key INTO v_from, v_key
      FROM public.agents a WHERE a.id = p_merged;
    v_edges := public.epigraph_author_move_edges(p_merged, p_into, p_act, p_seen);

    -- 371's link to a person goes with the author record. A link only ever ends
    -- (AIL09), so the survivor gets one of its own.
    SELECT l.id, l.human_agent_id, l.approved_by, l.reason INTO v_link
      FROM public.agent_identity_links l
     WHERE l.ingest_agent_id = p_merged AND l.revoked_at IS NULL FOR UPDATE;
    IF FOUND THEN
        SELECT l.human_agent_id INTO v_human FROM public.agent_identity_links l
         WHERE l.ingest_agent_id = p_into AND l.revoked_at IS NULL;
        IF FOUND AND v_human <> v_link.human_agent_id THEN
            RAISE EXCEPTION 'AGM09: author nodes % and % are linked to two different people; end '
                            'one link first; nothing was changed', p_merged, p_into
                USING ERRCODE = '55000';
        ELSIF v_human IS NULL AND v_link.human_agent_id <> p_into THEN
            UPDATE public.agent_identity_links l
               SET revoked_at = now(), revoked_by = COALESCE(v_principal, v_link.approved_by),
                   revoke_reason = 'author node merged into ' || p_into::text
             WHERE l.id = v_link.id;
            INSERT INTO public.agent_identity_links
                (ingest_agent_id, human_agent_id, approved_by, reason)
            VALUES (p_into, v_link.human_agent_id, v_link.approved_by, v_link.reason)
            RETURNING id INTO v_new;
            v_links := jsonb_build_array(jsonb_build_object('old', v_link.id, 'new', v_new));
        END IF;
    END IF;

    -- Which fields of the two rows differ, by name: never the values.
    SELECT COALESCE(jsonb_agg(f.f ORDER BY f.f), '[]'::jsonb) INTO v_dis
      FROM public.agents m, public.agents s,
           unnest(ARRAY['display_name', 'orcid', 'ror_id', 'labels', 'properties']) AS f(f)
     WHERE m.id = p_merged AND s.id = p_into
       AND to_jsonb(m) -> f.f IS DISTINCT FROM to_jsonb(s) -> f.f;

    -- The row stays in its group under a key no ingest derives, so the group's
    -- next ingest of this author makes a node of its own.
    PERFORM public.epigraph_author_set_scope(p_merged, v_from, v_retired, NULL);

    INSERT INTO public.agent_merges
        (act, basis, merged_agent_id, merged_into, orcid, old_scoped_name_key,
         retired_scoped_name_key, from_group_id, to_group_id, principal_id, reason, moved_edges,
         closed_edges, retired_edges, rewritten_records, moved_identity_links, disagreements)
    VALUES (p_act, p_basis, p_merged, p_into, p_orcid, v_key, v_retired, v_from, p_to_group,
            -- 503: a publicize or a share merges on the ORCID alone. Its own reason is
            -- about the publication, and stays in the act's event.
            v_principal, CASE WHEN p_act = 'named' THEN p_reason ELSE 'same_orcid' END,
            v_edges -> 'moved', v_edges -> 'closed', v_edges -> 'retired',
            v_edges -> 'records', v_links, v_dis)
    RETURNING id INTO v_merge;
    RETURN v_merge;
END $$;

-- 503's body.
CREATE OR REPLACE FUNCTION public.epigraph_merge_authors(
    p_canonical uuid, p_duplicate uuid, p_reason text)
RETURNS uuid
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_scope uuid;
    v_why text;
    v_orcids text[];
    v_c uuid[];
    v_d uuid[];
    v_merge uuid;
    v_ended uuid[];
BEGIN
    -- 503: the answer does not repeat what was given.
    IF p_reason IS NULL OR p_reason <> ALL (public.epigraph_author_merge_reasons('merge')) THEN
        RAISE EXCEPTION 'AGM02: the reason of an author merge is one of: %; nothing was '
                        'changed',
                        array_to_string(public.epigraph_author_merge_reasons('merge'), ', ')
            USING ERRCODE = '22023';
    END IF;
    PERFORM 1 FROM public.agents a
      WHERE a.id IN (p_canonical, p_duplicate) ORDER BY a.id FOR UPDATE;
    IF p_canonical IS NOT DISTINCT FROM p_duplicate
       OR (SELECT count(*) FROM public.agents a WHERE a.id IN (p_canonical, p_duplicate)) <> 2
       OR EXISTS (SELECT 1 FROM public.agent_merges m WHERE m.reverted_at IS NULL
                     AND m.merged_agent_id IN (p_canonical, p_duplicate)) THEN
        RAISE EXCEPTION 'AGM06: name two different author nodes, neither of them merged already; '
                        'nothing was changed'
            USING ERRCODE = '22023';
    END IF;
    SELECT a.scope_group_id INTO v_scope FROM public.agents a WHERE a.id = p_duplicate;
    IF v_scope IS NULL THEN
        RAISE EXCEPTION 'AGM07: % is a public node, and only a group''s node can be merged away; '
                        'nothing was changed', p_duplicate
            USING ERRCODE = '22023';
    END IF;
    SELECT array_agg(DISTINCT o) INTO v_orcids
      FROM (SELECT unnest(public.epigraph_author_recorded_orcids(p_canonical, NULL)) AS o
            UNION SELECT unnest(public.epigraph_author_recorded_orcids(p_duplicate, NULL))) x;
    v_why := COALESCE(public.epigraph_author_hold(p_canonical, NULL),
                      public.epigraph_author_hold(p_duplicate, NULL),
                      CASE WHEN public.epigraph_author_is_replaced(p_duplicate, NULL)
                           THEN 'author_replacement'
                           WHEN cardinality(v_orcids) > 1 THEN 'conflicting_orcid' END);
    IF v_why IS NOT NULL THEN
        RAISE EXCEPTION 'AGM08: author nodes % and % cannot be merged (%); nothing was changed',
                        p_canonical, p_duplicate, v_why
            USING ERRCODE = '22023';
    END IF;
    -- 503: neither list has more than one entry here, or the merge was refused.
    IF p_reason = 'same_orcid' AND (
           cardinality(v_orcids) IS DISTINCT FROM 1
           OR public.epigraph_author_recorded_orcids(p_canonical, NULL)
              <> public.epigraph_author_recorded_orcids(p_duplicate, NULL)) THEN
        RAISE EXCEPTION 'AGM02: the reason same_orcid needs the same recorded ORCID on both '
                        'author nodes; nothing was changed'
            USING ERRCODE = '22023';
    END IF;
    v_c := ARRAY(SELECT x.agent_id FROM public.epigraph_agent_absorbed(p_canonical) x);
    v_d := ARRAY(SELECT x.agent_id FROM public.epigraph_agent_absorbed(p_duplicate) x);

    v_merge := public.epigraph_merge_author_node(
        p_duplicate, p_canonical, 'named', 'named', v_orcids[1],
        (SELECT a.scope_group_id FROM public.agents a WHERE a.id = p_canonical), p_reason, NULL);

    WITH u AS (
        UPDATE public.agent_kept_distinct k SET ended_at = now(), ended_by_merge = v_merge
         WHERE k.ended_at IS NULL
           AND ((k.agent_low = ANY (v_c) AND k.agent_high = ANY (v_d))
             OR (k.agent_low = ANY (v_d) AND k.agent_high = ANY (v_c)))
        RETURNING k.id)
    SELECT COALESCE(array_agg(u.id), ARRAY[]::uuid[]) INTO v_ended FROM u;
    INSERT INTO public.security_events (event_type, agent_id, success, details)
    VALUES ('author.merged', public.epigraph_principal_id(), true,
            jsonb_build_object('merge_id', v_merge, 'agent_id', p_duplicate,
                               'merged_into', p_canonical, 'marks_ended', to_jsonb(v_ended),
                               'reason', p_reason, 'migration', 476,
                               'session_user', session_user::text));
    RETURN v_merge;
END $$;

-- 503's body.
CREATE OR REPLACE FUNCTION public.epigraph_revert_agent_merge(p_merge uuid, p_reason text)
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    m record;
    x record;
    v_principal uuid := public.epigraph_principal_id();
    v_key bytea;
    v_holder uuid;
    v_keys bytea[];        -- the scoped keys of the node and of what it absorbed
    v_orcid text;          -- the ORCID of the merge, when this node records it
    v_newer uuid[];
    v_same boolean;
    v_rows bigint;
    v_back bigint := 0;
    v_left jsonb := '[]'::jsonb;
    v_reopened bigint := 0;
    v_held jsonb;          -- 503: what the survivor holds by this merge
    v_other record;
    v_for_survivor jsonb := '[]'::jsonb;
    v_link uuid;
    v_links_for_survivor jsonb := '[]'::jsonb;
    v_renewed jsonb := '[]'::jsonb;
    v_part jsonb;
    v_records bigint := 0;
    v_records_left jsonb := '[]'::jsonb;
    v_now jsonb;
    v_list jsonb;
    v_signed jsonb;
    v_links bigint := 0;
    v_marks uuid[];
    v_report jsonb;
BEGIN
    -- 503: the answer does not repeat what was given.
    IF p_reason IS NULL OR p_reason <> ALL (public.epigraph_author_merge_reasons('undo')) THEN
        RAISE EXCEPTION 'AGM02: the reason of undoing an author merge is one of: %; nothing was '
                        'changed',
                        array_to_string(public.epigraph_author_merge_reasons('undo'), ', ')
            USING ERRCODE = '22023';
    END IF;
    SELECT * INTO m FROM public.agent_merges am WHERE am.id = p_merge;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'AGM01: no author merge %; nothing was changed', p_merge
            USING ERRCODE = '22023';
    END IF;
    -- As the acts: the ingest's lock, the nodes, then the record.
    IF m.orcid IS NOT NULL THEN
        PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
            'epigraph:ingest-author:' || m.from_group_id::text || ':orcid:' || m.orcid, 0));
    END IF;
    PERFORM 1 FROM public.agents a
      WHERE a.id IN (m.merged_agent_id, m.merged_into) ORDER BY a.id FOR UPDATE;
    SELECT * INTO m FROM public.agent_merges am WHERE am.id = p_merge FOR UPDATE;
    IF m.reverted_at IS NOT NULL THEN
        RAISE EXCEPTION 'AGM03: author merge % was reverted at %; nothing was changed',
                        p_merge, m.reverted_at
            USING ERRCODE = '55000';
    END IF;
    IF EXISTS (SELECT 1 FROM public.agent_merges n
                WHERE n.merged_agent_id = m.merged_into AND n.reverted_at IS NULL) THEN
        RAISE EXCEPTION 'AGM04: % was itself merged into another node since; revert that merge '
                        'first; nothing was changed', m.merged_into
            USING ERRCODE = '55000';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM public.agents a
                    WHERE a.id = m.merged_agent_id AND a.scope_group_id = m.from_group_id
                      AND a.scoped_name_key = m.retired_scoped_name_key) THEN
        RAISE EXCEPTION 'AGM05: author node % no longer has its retired key; nothing was changed',
                        m.merged_agent_id
            USING ERRCODE = '55000';
    END IF;

    SELECT a.id INTO v_holder FROM public.agents a
     WHERE a.scope_group_id = m.from_group_id AND a.scoped_name_key = m.old_scoped_name_key;
    v_key := CASE WHEN v_holder IS NULL THEN m.old_scoped_name_key
                  ELSE sha256(convert_to('epigraph:reverted-author:' || p_merge::text, 'UTF8')) END;
    PERFORM public.epigraph_author_set_scope(m.merged_agent_id, m.from_group_id, v_key, NULL);

    -- 503: the moved edges in force on the survivor, read before any goes back:
    -- `what` stays as it was at the merge; who may read the edge (`how`) can
    -- change, and not alike for two edges when one is declared private. One not
    -- in force, closed by this merge or retracted since, is nothing the survivor
    -- loses.
    SELECT COALESCE(jsonb_object_agg(e.id::text, jsonb_build_object(
               'what', jsonb_build_object(
                   'source', e.source_id, 'source_type', e.source_type,
                   'target', e.target_id, 'target_type', e.target_type,
                   'relationship', e.relationship,
                   'by', COALESCE(e.properties -> 'ingest_written' ->> 'by',
                                  (SELECT min(substr(l, 28)) FROM unnest(e.labels) l
                                    WHERE l LIKE 'epigraph:ingest_written_by:%')),
                   'ingested_by', e.properties ->> 'ingested_by',
                   'pending', e.properties ->> 'pending_countersign'),
               'how', jsonb_build_object(
                   'visibility', e.visibility, 'owner', e.owner_group_id,
                   'co_owner', e.co_owner_group_id))), '{}'::jsonb)
      INTO v_held
      FROM jsonb_each(m.moved_edges) j(k, v) JOIN public.edges e ON e.id = j.k::uuid
     WHERE (e.valid_to IS NULL OR e.valid_to > now())
       AND CASE WHEN j.v ->> 'end' = 'source' THEN e.source_type = 'agent'
                                                   AND e.source_id = m.merged_into
                ELSE e.target_type = 'agent' AND e.target_id = m.merged_into END;

    FOR x IN SELECT j.k::uuid AS id, j.v AS was FROM jsonb_each(m.moved_edges) j(k, v) ORDER BY 1
    LOOP
        SELECT (e.visibility::text, e.owner_group_id::text, e.co_owner_group_id::text)
               IS NOT DISTINCT FROM (x.was #>> '{now,visibility}', x.was #>> '{now,owner}',
                                     x.was #>> '{now,co_owner}')
          INTO v_same FROM public.edges e WHERE e.id = x.id FOR UPDATE;
        v_rows := 0;
        PERFORM pg_catalog.set_config('epigraph.ingest_written_edge', 'on', true);
        BEGIN
            IF x.was ->> 'end' = 'source' THEN
                UPDATE public.edges e SET source_id = m.merged_agent_id
                 WHERE e.id = x.id AND e.relationship = x.was ->> 'relationship'
                   AND e.source_type = 'agent' AND e.source_id = m.merged_into;
            ELSE
                UPDATE public.edges e SET target_id = m.merged_agent_id
                 WHERE e.id = x.id AND e.relationship = x.was ->> 'relationship'
                   AND e.target_type = 'agent' AND e.target_id = m.merged_into;
            END IF;
            GET DIAGNOSTICS v_rows = ROW_COUNT;
        EXCEPTION
            WHEN check_violation THEN
                -- 470: the edge's declaration leaves no room for its old end now.
                IF SQLERRM NOT LIKE 'TEN09%' THEN RAISE; END IF;
            WHEN foreign_key_violation THEN
                NULL;  -- its other end is gone since
        END;
        PERFORM pg_catalog.set_config('epigraph.ingest_written_edge', '', true);
        IF v_rows = 0 THEN
            v_left := v_left || to_jsonb(x.id);
            CONTINUE;
        END IF;
        v_back := v_back + 1;
        IF v_same THEN
            UPDATE public.edges e
               SET visibility = x.was ->> 'visibility', owner_group_id = (x.was ->> 'owner')::uuid,
                   co_owner_group_id = (x.was ->> 'co_owner')::uuid
             WHERE e.id = x.id
               AND (e.visibility::text, e.owner_group_id, e.co_owner_group_id)
                   IS DISTINCT FROM (x.was ->> 'visibility', (x.was ->> 'owner')::uuid,
                                     (x.was ->> 'co_owner')::uuid);
        END IF;
    END LOOP;

    FOR x IN SELECT j.k::uuid AS id, (j.v ->> 'prior_valid_to')::timestamptz AS prior,
                    (j.v ->> 'valid_to')::timestamptz AS set_to
               FROM jsonb_each(m.closed_edges || m.retired_edges) j(k, v) ORDER BY 1
    LOOP
        UPDATE public.edges e SET valid_to = x.prior WHERE e.id = x.id AND e.valid_to = x.set_to
           AND public.epigraph_author_edge_ends_exist(e.id);
        GET DIAGNOSTICS v_rows = ROW_COUNT;
        v_reopened := v_reopened + v_rows;
    END LOOP;

    -- 503: for each edge the survivor lost, one that a later standing merge into
    -- it closed as a repeat, unless one in force there says the same as either.
    -- Later only: what an earlier merge closed repeated another edge, which may
    -- have been retracted. One at a time, so that two records which repeated one
    -- credit give one back. The one with the lost edge's readers goes first; if
    -- that is the later of two, undoing its merge leaves the earlier one closed
    -- until its own merge is undone.
    -- The survivor's row is locked, so no other merge or undo of it runs.
    FOR x IN SELECT j.k::uuid AS id, j.v -> 'what' AS what, j.v -> 'how' AS how
               FROM jsonb_each(v_held) j(k, v) WHERE NOT v_left ? j.k ORDER BY 1
    LOOP
        WITH here AS (
            SELECT e.id, e.valid_to, jsonb_build_object(
                       'visibility', e.visibility, 'owner', e.owner_group_id,
                       'co_owner', e.co_owner_group_id) AS how
              FROM public.edges e
             WHERE e.source_id = (x.what ->> 'source')::uuid
               AND e.source_type = x.what ->> 'source_type'
               AND e.target_id = (x.what ->> 'target')::uuid
               AND e.target_type = x.what ->> 'target_type'
               AND e.relationship = x.what ->> 'relationship'
               AND COALESCE(e.properties -> 'ingest_written' ->> 'by',
                            (SELECT min(substr(l, 28)) FROM unnest(e.labels) l
                              WHERE l LIKE 'epigraph:ingest_written_by:%'))
                   IS NOT DISTINCT FROM x.what ->> 'by'
               AND e.properties ->> 'ingested_by' IS NOT DISTINCT FROM x.what ->> 'ingested_by'
               AND e.properties ->> 'pending_countersign' IS NOT DISTINCT FROM x.what ->> 'pending'
        ), closed AS (
            SELECT h.id, h.how, n.id AS merge_id, n.merged_agent_id, n.seq, h.valid_to AS set_to,
                   (n.closed_edges -> h.id::text ->> 'prior_valid_to')::timestamptz AS prior
              FROM here h JOIN public.agent_merges n
                ON n.merged_into = m.merged_into AND n.reverted_at IS NULL AND n.seq > m.seq
               AND h.valid_to = (n.closed_edges -> h.id::text ->> 'valid_to')::timestamptz
        )
        SELECT c.* INTO v_other FROM closed c
         WHERE (c.prior IS NULL OR c.prior > now())
           AND public.epigraph_author_edge_ends_exist(c.id)
           AND NOT EXISTS (SELECT 1 FROM here h
                            WHERE (h.valid_to IS NULL OR h.valid_to > now())
                              AND h.id <> c.id AND h.how IN (c.how, x.how))
         ORDER BY (c.how = x.how) DESC, c.seq, c.id LIMIT 1;
        CONTINUE WHEN NOT FOUND;
        UPDATE public.edges e SET valid_to = v_other.prior
         WHERE e.id = v_other.id AND e.valid_to = v_other.set_to;
        GET DIAGNOSTICS v_rows = ROW_COUNT;
        IF v_rows = 1 THEN
            v_for_survivor := v_for_survivor || jsonb_build_object(
                'edge_id', v_other.id, 'merge_id', v_other.merge_id,
                'agent_id', v_other.merged_agent_id, 'in_place_of', x.id);
        END IF;
    END LOOP;

    PERFORM pg_catalog.set_config('epigraph.ingest_record_edge', 'on', true);
    FOR x IN SELECT j.k::uuid AS id, j.v AS was FROM jsonb_each(m.rewritten_records) j(k, v)
              ORDER BY 1
    LOOP
        v_now := NULL;
        v_list := NULL;
        v_signed := NULL;
        SELECT r.properties -> 'ingest_authors' INTO v_now FROM public.edges r
         WHERE r.id = x.id AND public.epigraph_author_edge_ends_exist(r.id) FOR UPDATE;
        IF v_now ? m.merged_into::text THEN
            -- The first list a merge found that explains the present one.
            SELECT public.epigraph_author_record_replay(
                       x.id, b.rewritten_records -> x.id::text -> 'was', p_merge)
              INTO v_list FROM public.agent_merges b
             WHERE b.rewritten_records ? x.id::text
               AND public.epigraph_author_record_replay(
                       x.id, b.rewritten_records -> x.id::text -> 'was', NULL) = v_now
             ORDER BY b.seq LIMIT 1;
            IF v_list IS NULL THEN
                -- Somebody rewrote it since: only this merge's own change.
                SELECT jsonb_agg(j.v ORDER BY j.n, j.o) INTO v_list
                  FROM (SELECT l.v, l.n, 1 AS o
                          FROM jsonb_array_elements_text(v_now) WITH ORDINALITY l(v, n)
                         WHERE l.v <> m.merged_into::text OR x.was -> 'was' ? m.merged_into::text
                        UNION ALL
                        SELECT m.merged_agent_id::text, l.n, 0
                          FROM jsonb_array_elements_text(v_now) WITH ORDINALITY l(v, n)
                         WHERE l.v = m.merged_into::text
                           AND NOT v_now ? m.merged_agent_id::text) j;
            ELSE
                SELECT b.rewritten_records -> x.id::text INTO v_signed FROM public.agent_merges b
                 WHERE b.rewritten_records -> x.id::text -> 'was' = v_list
                 ORDER BY b.seq DESC LIMIT 1;
            END IF;
            UPDATE public.edges r
               SET properties = jsonb_set(r.properties, '{ingest_authors}', v_list),
                   signature = decode(v_signed ->> 'signature', 'hex'),
                   signer_id = (v_signed ->> 'signer')::uuid,
                   content_hash = decode(v_signed ->> 'content_hash', 'hex')
             WHERE r.id = x.id;
        END IF;
        IF v_signed IS NULL THEN
            v_records_left := v_records_left || to_jsonb(x.id);
        ELSE
            v_records := v_records + 1;
        END IF;
    END LOOP;
    PERFORM pg_catalog.set_config('epigraph.ingest_record_edge', '', true);

    FOR x IN SELECT l.id, l.human_agent_id, l.approved_by, l.reason, j.v ->> 'old' AS was
               FROM jsonb_array_elements(m.moved_identity_links) j(v)
               JOIN public.agent_identity_links l ON l.id = (j.v ->> 'new')::uuid
              WHERE l.revoked_at IS NULL
    LOOP
        UPDATE public.agent_identity_links l
           SET revoked_at = now(), revoked_by = COALESCE(v_principal, x.approved_by),
               revoke_reason = 'author merge ' || p_merge::text || ' reverted'
         WHERE l.id = x.id;
        INSERT INTO public.agent_identity_links (ingest_agent_id, human_agent_id, approved_by, reason)
        VALUES (m.merged_agent_id, x.human_agent_id, x.approved_by, x.reason)
        RETURNING id INTO v_link;
        v_links := v_links + 1;

        -- 503: a standing merge into this node may have brought it the link. It
        -- names the row that ended with this node's merge: name the new one, or
        -- its own undo would find nothing to give back.
        WITH up AS (
            UPDATE public.agent_merges b
               SET moved_identity_links = (
                   SELECT jsonb_agg(CASE WHEN j.v ->> 'new' = x.was
                                         THEN j.v || jsonb_build_object('new', v_link)
                                         ELSE j.v END ORDER BY j.o)
                     FROM jsonb_array_elements(b.moved_identity_links)
                          WITH ORDINALITY AS j(v, o))
             WHERE b.merged_into = m.merged_agent_id AND b.reverted_at IS NULL
               AND b.moved_identity_links @> jsonb_build_array(jsonb_build_object('new', x.was))
            RETURNING b.id, b.seq
        )
        SELECT COALESCE(jsonb_agg(jsonb_build_object(
                   'merge_id', up.id, 'link_id', v_link, 'in_place_of', x.was)
                   ORDER BY up.seq), '[]'::jsonb)
          INTO v_part FROM up;
        v_renewed := v_renewed || v_part;

        -- 503: as for a credit: the first later record still merged into the
        -- survivor that kept a link of its own to the same person. It moves as a
        -- merge moves one, and that merge records it, so its undo gives it back.
        SELECT l.id, l.human_agent_id, l.approved_by, l.reason, n.id AS merge_id,
               n.merged_agent_id
          INTO v_other
          FROM public.agent_merges n
          JOIN public.agent_identity_links l
            ON l.ingest_agent_id = n.merged_agent_id AND l.revoked_at IS NULL
         WHERE n.merged_into = m.merged_into AND n.reverted_at IS NULL AND n.seq > m.seq
           AND l.human_agent_id = x.human_agent_id
         ORDER BY n.seq LIMIT 1 FOR UPDATE OF l;
        CONTINUE WHEN NOT FOUND;
        UPDATE public.agent_identity_links l
           SET revoked_at = now(), revoked_by = COALESCE(v_principal, v_other.approved_by),
               revoke_reason = 'author node merged into ' || m.merged_into::text
         WHERE l.id = v_other.id;
        INSERT INTO public.agent_identity_links (ingest_agent_id, human_agent_id, approved_by, reason)
        VALUES (m.merged_into, v_other.human_agent_id, v_other.approved_by, v_other.reason)
        RETURNING id INTO v_link;
        UPDATE public.agent_merges n
           SET moved_identity_links = n.moved_identity_links
               || jsonb_build_object('old', v_other.id, 'new', v_link)
         WHERE n.id = v_other.merge_id;
        v_links_for_survivor := v_links_for_survivor || jsonb_build_object(
            'link_id', v_link, 'merge_id', v_other.merge_id,
            'agent_id', v_other.merged_agent_id, 'in_place_of', x.id);
    END LOOP;

    -- Who else is this author: a person's merge may have taken its ORCID from the
    -- survivor alone, and then it says nothing about this node.
    v_keys := ARRAY(SELECT n.old_scoped_name_key FROM public.agent_merges n
                     WHERE n.reverted_at IS NULL AND n.merged_agent_id IN (
                           SELECT b.agent_id
                             FROM public.epigraph_agent_absorbed(m.merged_agent_id) b));
    v_orcid := CASE WHEN m.basis = 'orcid' OR m.orcid = ANY (
                        public.epigraph_author_recorded_orcids(m.merged_agent_id, NULL))
                    THEN m.orcid END;
    SELECT array_agg(n.merged_agent_id ORDER BY n.seq) INTO v_newer
      FROM public.agent_merges n
     WHERE n.merged_into = m.merged_into AND n.reverted_at IS NULL AND n.seq > m.seq
       AND n.from_group_id = m.from_group_id
       AND (n.orcid = v_orcid OR n.old_scoped_name_key = ANY (v_keys));
    WITH pairs AS (
        SELECT LEAST(m.merged_agent_id, m.merged_into) AS lo,
               GREATEST(m.merged_agent_id, m.merged_into) AS hi
        UNION
        -- Every other node of the group that is this author: it records that
        -- ORCID, or has a key of the node or of one the node absorbed.
        SELECT LEAST(a.id, m.merged_into), GREATEST(a.id, m.merged_into)
          FROM public.agents a
         WHERE a.scope_group_id = m.from_group_id AND a.id <> m.merged_into
           AND NOT EXISTS (SELECT 1 FROM public.agent_merges n
                            WHERE n.merged_agent_id = a.id AND n.reverted_at IS NULL)
           AND (a.scoped_name_key = ANY (v_keys)
                OR v_orcid = ANY (public.epigraph_author_recorded_orcids(a.id, NULL)))
        UNION
        SELECT k.agent_low, k.agent_high FROM public.agent_kept_distinct k
         WHERE k.ended_by_merge = p_merge
    ), ins AS (
        INSERT INTO public.agent_kept_distinct (agent_low, agent_high, from_merge, reason)
        SELECT pairs.lo, pairs.hi, p_merge, p_reason FROM pairs
        ON CONFLICT (agent_low, agent_high) WHERE ended_at IS NULL DO NOTHING
        RETURNING id)
    SELECT COALESCE(array_agg(ins.id), ARRAY[]::uuid[]) INTO v_marks FROM ins;

    v_report := jsonb_build_object(
        'merge_id', p_merge, 'agent_id', m.merged_agent_id, 'merged_into', m.merged_into,
        'edges_moved_back', v_back, 'edges_left', v_left, 'edges_reopened', v_reopened,
        'reopened_for_survivor', v_for_survivor,
        'records_restored', v_records, 'records_left', v_records_left,
        'links_restored', v_links, 'links_for_survivor', v_links_for_survivor,
        'merge_links_renewed', v_renewed,
        'kept_distinct', to_jsonb(v_marks))
        || CASE WHEN v_holder IS NULL THEN '{}'::jsonb
                ELSE jsonb_build_object('identity_not_restored', v_holder) END
        || CASE WHEN v_newer IS NULL THEN '{}'::jsonb
                ELSE jsonb_build_object('newer_still_merged', to_jsonb(v_newer)) END;
    UPDATE public.agent_merges am
       SET reverted_at = now(), reverted_by = session_user::text, revert_reason = p_reason,
           revert_report = v_report
     WHERE am.id = p_merge;
    INSERT INTO public.security_events (event_type, agent_id, success, details)
    VALUES ('author.merge_reverted', v_principal, true,
            v_report || jsonb_build_object('reason', p_reason, 'migration', 476,
                                           'session_user', session_user::text));
    RETURN v_report;
END $$;

-- 476's body.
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
    -- 476: the author nodes of the act's claims and papers follow them.
    PERFORM public.epigraph_widen_act_authors(
        p_claims,
        v_widened || ARRAY(SELECT (x ->> 'merged_into')::uuid FROM jsonb_array_elements(v_merged) x),
        p_from, p_to_group, p_act, p_reason);
END $$;

-- 406's body.
CREATE OR REPLACE FUNCTION public.epigraph_revert_paper_merge(p_merge uuid, p_reason text)
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    m record;
    x record;
    v_rows bigint;
    v_back bigint := 0;
    v_left bigint := 0;
    v_reopened bigint := 0;
    v_report jsonb;
BEGIN
    IF p_reason IS NULL OR btrim(p_reason) = '' THEN
        RAISE EXCEPTION 'PTM02: reverting a paper merge needs a reason; nothing was changed'
            USING ERRCODE = '22023';
    END IF;
    SELECT * INTO m FROM public.paper_merges pm WHERE pm.id = p_merge FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'PTM01: no paper merge %; nothing was changed', p_merge
            USING ERRCODE = '22023';
    END IF;
    IF m.reverted_at IS NOT NULL THEN
        RAISE EXCEPTION 'PTM03: paper merge % was reverted at %; nothing was changed',
                        p_merge, m.reverted_at
            USING ERRCODE = '55000';
    END IF;
    PERFORM 1 FROM public.papers p
      WHERE p.id IN (m.merged_paper_id, m.merged_into) ORDER BY p.id FOR UPDATE;
    IF EXISTS (SELECT 1 FROM public.papers k, public.papers s
                WHERE s.id = m.merged_paper_id AND k.id <> s.id AND k.doi = m.old_doi
                  AND (CASE WHEN k.visibility::text = 'public'
                            THEN '00000000-0000-0000-0000-000000000000'::uuid
                            ELSE k.owner_group_id END)
                      = (CASE WHEN s.visibility::text = 'public'
                              THEN '00000000-0000-0000-0000-000000000000'::uuid
                              ELSE s.owner_group_id END)) THEN
        RAISE EXCEPTION 'PTM04: another row of paper %''s scope holds its old key again; '
                        'nothing was changed', m.merged_paper_id
            USING ERRCODE = '55000';
    END IF;
    UPDATE public.papers p SET doi = m.old_doi
     WHERE p.id = m.merged_paper_id AND p.doi = m.retired_doi;
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    IF v_rows <> 1 THEN
        RAISE EXCEPTION 'PTM05: paper % no longer holds its retired key; nothing was changed',
                        m.merged_paper_id
            USING ERRCODE = '55000';
    END IF;
    INSERT INTO public.paper_correction_audit
        (paper_id, act, old_doi, new_doi, reason, principal_id, actor)
    VALUES (m.merged_paper_id, 'doi.correct', m.retired_doi, m.old_doi,
            'paper merge ' || p_merge::text || ' reverted: ' || p_reason,
            public.epigraph_principal_id(), session_user::text);
    -- The unresolved-key mark the retirement cleared comes back with the key.
    IF m.unresolved_mark IS NOT NULL THEN
        INSERT INTO public.paper_key_unresolved (paper_id, marked_at, audit_id)
        VALUES (m.merged_paper_id, (m.unresolved_mark ->> 'marked_at')::timestamptz,
                (m.unresolved_mark ->> 'audit_id')::uuid)
        ON CONFLICT (paper_id) DO NOTHING;
    END IF;

    PERFORM pg_catalog.set_config('epigraph.ingest_written_edge', 'on', true);
    FOR x IN SELECT (j ->> 'edge_id')::uuid AS id, j ->> 'end' AS end_,
                    j ->> 'relationship' AS rel
               FROM jsonb_array_elements(m.moved_edges) j
              ORDER BY 1
    LOOP
        UPDATE public.edges e
           SET source_id = CASE WHEN x.end_ IN ('source', 'both')
                                THEN m.merged_paper_id ELSE e.source_id END,
               target_id = CASE WHEN x.end_ IN ('target', 'both')
                                THEN m.merged_paper_id ELSE e.target_id END
         WHERE e.id = x.id AND e.relationship::text = x.rel
           AND (x.end_ NOT IN ('source', 'both')
                OR (e.source_type = 'paper' AND e.source_id = m.merged_into))
           AND (x.end_ NOT IN ('target', 'both')
                OR (e.target_type = 'paper' AND e.target_id = m.merged_into));
        GET DIAGNOSTICS v_rows = ROW_COUNT;
        v_back := v_back + v_rows;
        v_left := v_left + 1 - v_rows;
    END LOOP;
    PERFORM pg_catalog.set_config('epigraph.ingest_written_edge', '', true);

    FOR x IN SELECT k::uuid AS id, (v ->> 'prior_valid_to')::timestamptz AS prior,
                    (v ->> 'valid_to')::timestamptz AS set_to
               FROM jsonb_each(m.closed_edges) AS c(k, v)
              ORDER BY 1
    LOOP
        UPDATE public.edges e SET valid_to = x.prior
         WHERE e.id = x.id AND e.valid_to = x.set_to;
        GET DIAGNOSTICS v_rows = ROW_COUNT;
        v_reopened := v_reopened + v_rows;
    END LOOP;

    v_report := jsonb_build_object('merge_id', p_merge,
                                   'paper_id', m.merged_paper_id,
                                   'merged_into', m.merged_into,
                                   'edges_moved_back', v_back,
                                   'edges_left', v_left,
                                   'edges_reopened', v_reopened,
                                   'unresolved_mark_restored', m.unresolved_mark IS NOT NULL,
                                   'records_kept_on_survivor', to_jsonb(m.records_copied));
    UPDATE public.paper_merges pm
       SET reverted_at = now(), reverted_by = session_user::text,
           revert_reason = p_reason, revert_report = v_report
     WHERE pm.id = p_merge;
    INSERT INTO public.security_events (event_type, agent_id, success, details)
    VALUES ('paper.merge_reverted', public.epigraph_principal_id(), true,
            v_report || jsonb_build_object('reason', p_reason, 'migration', 406,
                                           'session_user', session_user::text));
    RETURN v_report;
END $$;

DROP FUNCTION IF EXISTS public.epigraph_paper_merge_reasons(text);
ALTER TABLE public.agent_merges DROP CONSTRAINT IF EXISTS agent_merges_public_check;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM public.agent_merges m WHERE m.from_group_id IS NULL) THEN
        RAISE NOTICE '517-undo: the record of an undone merge of a public author record stays, so '
                     'from_group_id, old_scoped_name_key and retired_scoped_name_key stay nullable.';
    ELSE
        ALTER TABLE public.agent_merges
            ALTER COLUMN from_group_id SET NOT NULL,
            ALTER COLUMN old_scoped_name_key SET NOT NULL,
            ALTER COLUMN retired_scoped_name_key SET NOT NULL;
    END IF;
END $$;
COMMIT;
