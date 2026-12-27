-- 503: the reason of an author merge and of its undo is a code, a merge closes
-- no relation but a repeated authorship, and undoing one merge leaves the
-- survivor the credits and the identity link its other merges gave it. Backlog
-- 34864fb5 (in part).
--
-- WHAT IT CHANGES, in 476's author merge:
--   * REASONS. `epigraph_merge_authors` and `epigraph_revert_agent_merge` take
--     one of a fixed list of codes (`epigraph_author_merge_reasons`, the one
--     place it is written) and refuse anything else with AGM02, which names the
--     codes and does not repeat what was given. So `agent_merges.reason`,
--     `agent_merges.revert_reason`, `agent_kept_distinct.reason` and the events
--     `author.merged` and `author.merge_reverted` hold a code. The merge that a
--     publicize or a share makes is recorded as `same_orcid`, the one ground it
--     has; the act's own reason stays where it is, in the act's events. A person
--     may give `same_orcid` only where an ingest recorded the same ORCID on both
--     records (AGM02 otherwise): the code states a fact.
--   * RELATIONS. A moved edge that states what the survivor already held is
--     closed only when it is an authorship of a claim or a document: a name of
--     `epigraph_author_credit_names` but `amplified_by` and `interpreted_by`,
--     which say that the agent repeated or interpreted the work and not that it
--     made it. Two affiliations, or any other two relations with
--     the same ends, are both kept: they may differ in their dates or in
--     anything else they carry. An edge between the two merged nodes is retired
--     as before, since it would join the survivor to itself.
--   * UNDO. Two records of one author, both credited on one work, merge into a
--     third: the first one's edge stays in force there, the second one's is
--     closed as its repeat. Undoing the first merge takes the edge in force
--     away. The undo now reopens one edge that a later standing merge into the
--     survivor closed as a repeat of it, unless one in force still says the
--     same, and names it in its report (`reopened_for_survivor`). An earlier
--     merge closed its repeats of some other edge, so theirs stay closed: a
--     credit retracted before this merge does not come back. That other merge's
--     record is left as it is: its own undo takes the edge back with the rest
--     and finds it open already.
--   * LINKS. 371's link to a person follows the same rule. Where the survivor
--     had none it moved with the merge; a record merged later kept its own link
--     to the same person. When the undo takes the survivor's link back, the
--     link of the first such later record moves to the survivor, and its merge
--     records that (`links_for_survivor`). A link only ever ends (AIL09), so a
--     link given back is a new row: a standing merge into the record that gets
--     it back, which named the ended row, now names the new one, and its own
--     undo gives the link on (`merge_links_renewed`).
--
-- WHAT IT LEAVES: every row. A merge or a mark recorded before this keeps its
-- text, and such a merge can be undone, with a code. For that reason the lists
-- are not CHECKs on the two tables: a CHECK, NOT VALID included, is asked again
-- on every later update of a row, and undoing a merge updates its row. The
-- tables are written by these functions; the application role has no privilege
-- on them. An undo restores what its own merge closed, whichever rule closed it:
-- the merge's record lists the edges. The reason of a publicize or a share is
-- not changed.
--
-- The four functions keep their signatures, owners and grants. 479 and 482 call
-- 476's functions; no migration but this one re-states one of these four.
--
-- PRECONDITION: each of the four has 476's body, else 55000 and nothing is
-- changed. Applies in any order with 477 to 500.
-- DEPLOY ORDER: any. A CLI from before this passes its text on, and the merge
-- is refused with the list of codes.
-- UNDO: docs/runbooks/503-undo.sql, before 476's.
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    r       record;
    v_found text;
BEGIN
    FOR r IN SELECT * FROM (VALUES
        ('public.epigraph_author_move_edges(uuid, uuid, text, jsonb)',
         '8440655405276d5b31703cb28fd764c0'),
        ('public.epigraph_merge_author_node(uuid, uuid, text, text, text, uuid, text, jsonb)',
         'db659e3678f563c3bf82e1daa7d22a87'),
        ('public.epigraph_merge_authors(uuid, uuid, text)',
         '5e6ef77ae085d2c8ee3efea748232d76'),
        ('public.epigraph_revert_agent_merge(uuid, text)',
         '46c9226fe420804755645d53a9536e2c'))
        AS t(sig, md5)
    LOOP
        SELECT pg_catalog.md5(p.prosrc) INTO v_found FROM pg_catalog.pg_proc p
         WHERE p.oid = pg_catalog.to_regprocedure(r.sig);
        IF v_found IS DISTINCT FROM r.md5 THEN
            RAISE EXCEPTION '503: % is not the one 476 wrote; found '
                            'md5 %. Nothing was changed',
                            r.sig, COALESCE(v_found, '(absent)')
                USING ERRCODE = '55000';
        END IF;
    END LOOP;
END $$;

-- The codes, by verb. `merge_authors::REASONS` and `UNDO_REASONS` of the operator
-- CLI repeat them; a test compares. `rollback` is for taking 476 back out,
-- which needs every merge undone first.
CREATE FUNCTION public.epigraph_author_merge_reasons(p_verb text)
RETURNS text[]
LANGUAGE sql IMMUTABLE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
    SELECT CASE p_verb
        WHEN 'merge' THEN ARRAY['same_orcid', 'author_confirmed', 'publication_record',
                                'mistaken_undo']
        WHEN 'undo' THEN ARRAY['different_people', 'wrong_orcid', 'author_request',
                               'not_confirmed', 'rollback']
        ELSE ARRAY[]::text[] END
$$;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        ALTER FUNCTION public.epigraph_author_merge_reasons(text) OWNER TO epigraph_maintenance;
    END IF;
    REVOKE EXECUTE ON FUNCTION public.epigraph_author_merge_reasons(text) FROM PUBLIC;
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app') THEN
        REVOKE EXECUTE ON FUNCTION public.epigraph_author_merge_reasons(text) FROM epigraph_app;
    END IF;
END $$;

-- 476's body; the closing of what the survivor already held is limited to
-- authorships.
CREATE OR REPLACE FUNCTION public.epigraph_author_move_edges(
    p_merged uuid, p_into uuid, p_act text, p_seen jsonb)
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_was jsonb;
    v_self uuid[];
    v_ids uuid[];
    v_old jsonb;
    v_moved jsonb;
    v_closed jsonb;
    v_retired_edges jsonb;
    v_records jsonb;
BEGIN
    -- An edge between the two would join the survivor to itself: retired where
    -- it is, and recorded. One that is not in force stays where it is.
    SELECT COALESCE(array_agg(e.id), ARRAY[]::uuid[]) INTO v_self
      FROM public.edges e
     WHERE e.source_type = 'agent' AND e.target_type = 'agent'
       AND ((e.source_id = p_merged AND e.target_id = p_into)
         OR (e.source_id = p_into AND e.target_id = p_merged));
    WITH was AS (
        SELECT e.id, e.valid_to FROM public.edges e
         WHERE e.id = ANY (v_self) AND (e.valid_to IS NULL OR e.valid_to > now())
         ORDER BY e.id FOR UPDATE
    ), cl AS (
        UPDATE public.edges e
           SET valid_to = CASE WHEN e.valid_from >= now()
                               THEN e.valid_from + interval '1 microsecond' ELSE now() END
          FROM was WHERE e.id = was.id
        RETURNING e.id, was.valid_to AS prior, e.valid_to
    )
    SELECT COALESCE(jsonb_object_agg(cl.id::text, jsonb_build_object(
                        'prior_valid_to', cl.prior, 'valid_to', cl.valid_to)), '{}'::jsonb)
      INTO v_retired_edges FROM cl;

    -- What each edge was, for the revert. A signature stays on the edge: 117
    -- keeps it where a privileged frame records where an assertion moved. An
    -- edge whose other end is gone refuses every update and stays where it is.
    SELECT COALESCE(jsonb_object_agg(o.id::text, o.was), '{}'::jsonb),
           COALESCE(array_agg(o.id), ARRAY[]::uuid[])
      INTO v_old, v_ids
      FROM (SELECT e.id, jsonb_strip_nulls(jsonb_build_object(
                       'end', CASE WHEN e.source_type = 'agent' AND e.source_id = p_merged
                                   THEN 'source' ELSE 'target' END,
                       'relationship', e.relationship,
                       'visibility', e.visibility, 'owner', e.owner_group_id,
                       'co_owner', e.co_owner_group_id)) AS was
              FROM public.edges e
             WHERE ((e.source_type = 'agent' AND e.source_id = p_merged)
                 OR (e.target_type = 'agent' AND e.target_id = p_merged))
               AND NOT (e.id = ANY (v_self))
               AND public.epigraph_author_edge_ends_exist(e.id)
             ORDER BY e.id FOR UPDATE) o;
    IF NOT p_seen ?& v_ids::text[] THEN
        RAISE EXCEPTION 'AGM12: an author record changed while the act ran; nothing was changed, '
                        'retry'
            USING ERRCODE = '40001';
    END IF;
    v_was := public.epigraph_author_edges_was(ARRAY[p_merged]);

    -- Every edge, whatever its relationship and whether or not in force, under
    -- the ingest's declaration so each keeps its ingest marker.
    PERFORM pg_catalog.set_config('epigraph.ingest_written_edge', 'on', true);
    UPDATE public.edges e
       SET source_id = CASE WHEN e.source_type = 'agent' AND e.source_id = p_merged
                            THEN p_into ELSE e.source_id END,
           target_id = CASE WHEN e.target_type = 'agent' AND e.target_id = p_merged
                            THEN p_into ELSE e.target_id END
     WHERE e.id = ANY (v_ids);
    PERFORM pg_catalog.set_config('epigraph.ingest_written_edge', '', true);
    IF p_act <> 'named' THEN
        PERFORM public.epigraph_author_edges_settle(
            (SELECT COALESCE(jsonb_object_agg(j.k, j.w), '{}'::jsonb) FROM jsonb_each(v_was) j(k, w)
              WHERE j.k::uuid = ANY (v_ids)), p_into, ARRAY[]::uuid[]);
    ELSIF EXISTS (
        -- A person's merge widens nothing.
        SELECT 1 FROM public.edges e
         WHERE e.id = ANY (v_ids) AND v_old -> e.id::text ->> 'visibility' = 'group'
           AND (e.visibility::text = 'public'
                OR EXISTS (SELECT 1 FROM unnest(ARRAY[e.owner_group_id, e.co_owner_group_id]) g
                            WHERE g IS NOT NULL
                              AND g <> '00000000-0000-0000-0000-00000000dead'::uuid
                              AND g::text IS DISTINCT FROM (v_old -> e.id::text ->> 'owner')
                              AND g::text IS DISTINCT FROM (v_old -> e.id::text ->> 'co_owner')))) THEN
        RAISE EXCEPTION 'AGM10: merging author node % into % would let someone read an edge they '
                        'cannot read now; publicize or share the work instead; nothing was changed',
                        p_merged, p_into
            USING ERRCODE = '42501';
    END IF;

    -- The ingest records of the node's documents name their authors by id. The
    -- survivor takes the node's place in each, once; a signature covers the
    -- list, so it goes, and is kept for the revert.
    PERFORM pg_catalog.set_config('epigraph.ingest_record_edge', 'on', true);
    WITH docs AS (
        SELECT DISTINCT e.target_id AS id FROM public.edges e
         WHERE e.id = ANY (v_ids) AND e.source_id = p_into AND e.source_type = 'agent'
           AND e.target_type = 'paper'
    ), rec AS (
        SELECT r.id, r.properties -> 'ingest_authors' AS was, r.signature, r.signer_id,
               r.content_hash
          FROM public.edges r
         WHERE r.source_type = 'paper' AND r.source_id IN (SELECT docs.id FROM docs)
           AND r.relationship = 'ingested_claim'
           AND r.properties -> 'ingest_authors' ? p_merged::text
           AND public.epigraph_author_edge_ends_exist(r.id)
         ORDER BY r.id FOR UPDATE
    ), upd AS (
        UPDATE public.edges r
           SET properties = jsonb_set(r.properties, '{ingest_authors}', (
                   SELECT jsonb_agg(y.v ORDER BY y.n)
                     FROM (SELECT x.v, min(x.n) AS n
                             FROM (SELECT CASE WHEN j.v = p_merged::text THEN p_into::text
                                               ELSE j.v END AS v, j.n
                                     FROM jsonb_array_elements_text(rec.was)
                                          WITH ORDINALITY AS j(v, n)) x
                            GROUP BY x.v) y)),
               signature = NULL, signer_id = NULL, content_hash = NULL
          FROM rec WHERE r.id = rec.id
        RETURNING r.id, rec.was, r.properties -> 'ingest_authors' AS now_, rec.signature,
                  rec.signer_id, rec.content_hash
    )
    SELECT COALESCE(jsonb_object_agg(u.id::text, jsonb_strip_nulls(jsonb_build_object(
               'was', u.was, 'now', u.now_, 'signature', encode(u.signature, 'hex'),
               'signer', u.signer_id, 'content_hash', encode(u.content_hash, 'hex')))),
               '{}'::jsonb)
      INTO v_records FROM upd u;
    PERFORM pg_catalog.set_config('epigraph.ingest_record_edge', '', true);

    SELECT COALESCE(jsonb_object_agg(e.id::text, (v_old -> e.id::text) || jsonb_build_object(
               'now', jsonb_build_object('visibility', e.visibility, 'owner', e.owner_group_id,
                                         'co_owner', e.co_owner_group_id))), '{}'::jsonb)
      INTO v_moved FROM public.edges e WHERE e.id = ANY (v_ids);

    -- 503: a moved AUTHORSHIP of a claim or a document that the survivor
    -- already held is closed (406's rule), unless it says more: that it
    -- replaced an author, or that the author has confirmed what the survivor's
    -- edge still awaits. Any other relation is kept beside the one it
    -- resembles: the two may differ in what they carry, such as their dates.
    -- Two names of the credit list say that the agent repeated or interpreted
    -- the work, not that it made it, so they are such other relations.
    WITH par AS (
        SELECT m.id, m.valid_to AS prior
          FROM public.edges m
         WHERE m.id = ANY (v_ids) AND (m.valid_to IS NULL OR m.valid_to > now())
           AND lower(m.relationship) = ANY (public.epigraph_author_credit_names())
           AND lower(m.relationship) NOT IN ('amplified_by', 'interpreted_by')
           AND (m.source_type IN ('claim', 'paper') OR m.target_type IN ('claim', 'paper'))
           AND NOT COALESCE(m.properties ? 'replaces_author', false)
           AND EXISTS (
               SELECT 1 FROM public.edges c
                WHERE NOT (c.id = ANY (v_ids)) AND c.relationship = m.relationship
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
                  AND (c.properties ->> 'pending_countersign')
                      IS NOT DISTINCT FROM (m.properties ->> 'pending_countersign')
                  AND c.visibility = m.visibility
                  AND c.owner_group_id IS NOT DISTINCT FROM m.owner_group_id
                  AND c.co_owner_group_id IS NOT DISTINCT FROM m.co_owner_group_id)
         ORDER BY m.id FOR UPDATE
    ), cl AS (
        UPDATE public.edges e
           SET valid_to = CASE WHEN e.valid_from >= now()
                               THEN e.valid_from + interval '1 microsecond' ELSE now() END
          FROM par WHERE e.id = par.id
        RETURNING e.id, par.prior, e.valid_to
    )
    SELECT COALESCE(jsonb_object_agg(cl.id::text, jsonb_build_object(
                        'prior_valid_to', cl.prior, 'valid_to', cl.valid_to)), '{}'::jsonb)
      INTO v_closed FROM cl;

    RETURN jsonb_build_object('moved', v_moved, 'closed', v_closed, 'retired', v_retired_edges,
                              'records', v_records);
END $$;

-- 476's body; the merge record of an act holds a code.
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

-- 476's body; AGM02 is a reason that is not a code of `merge`, or `same_orcid`
-- for two records that do not both carry the same ORCID.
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

-- 476's body; AGM02 is a reason that is not a code of `undo`, and what the
-- survivor loses, credits and identity link, is given back from its later merges.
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
