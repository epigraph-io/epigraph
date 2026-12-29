-- 570_documents_go_back_with_claims.sql: a document that was published or shared together
-- with its claims goes back with them.
--
-- WHY. Publishing or sharing the last private claim of a group's document takes the
-- document's row along (406). `narrow_claims` took back the claims and the author records
-- (516) and left the document where it was, with its title.
--
-- 1. WHICH DOCUMENTS (`epigraph_paper_take_back_candidates`). A document with a link to a
--    claim taken back that the wider audience reads now, and that an act (`paper.widened`)
--    from the claim's group opened to exactly that audience. An act counts once: a
--    `paper.narrowed` row names, for each document that went back, the act it undid, so a
--    document somebody opens again later in another way is not taken back for the old one.
--    An operator's own narrowing writes no such row: a document narrowed by hand and
--    opened again in another way is still taken back for the first act.
--    A document that was public from the start is neither moved nor listed. So is one that
--    was merged into another group's row of the same document (`epigraph_revert_paper_merge`
--    undoes that).
--
-- 2. WHAT STAYS (`epigraph_narrow_act_papers`). It is asked what 406's guard asks: does
--    anything outside the group still rely on it, a public claim or a link of another group?
--    Also whether somebody who does not read the group recorded an ingest of the document
--    since it was opened, or a document of another group was merged into it. Then it stays
--    as it is: `kept`, `still_referenced`. A link with an experiment, a result
--    or an analysis counts when that row is public or another group's
--    (`epigraph_node_tenancy`), and a link with an agent counts always, as it does not say
--    who wrote it. Two links with an agent do not: a
--    credit (`epigraph_author_credit_names`, `author_replacement`), and an ingest's own
--    `processed_by` stamp from before the act or by a reader of the group, without which no
--    ingested document would ever go back. A document whose group has meanwhile stored a
--    row of the same key stays too: `kept`, `newer_copy`. The claims go back either way.
--    An ingest is dated by the start of its transaction: one that began before the act and
--    ended after it does not count, only the public claims it linked do.
--    When a share is taken back, 406's guard is told of the move and does not count, so the
--    count is made after it; the credit of an author the same share opened does not count,
--    as that record goes back in the next step.
--
-- 3. THE AUTHORS (516). An author listed only on a document that went back is no longer
--    still named there, and goes back too; one on a document that stays is listed as before.
--
-- 4. THE LOCKS. The documents are locked after the claims, as a publish or a share takes
--    them, and after the rows of `readable_set_epochs` that the act writes (452): a publish
--    holds the public one from its first statement and asks for its documents later, another
--    team's publish of its own copy of the same document too. All of it in the same turns and with the same limit (545): a turn that does not get every
--    document gives back the claims as well, and after 5 s, or the session's own shorter
--    `lock_timeout`, the act is refused with `VIS04` (40001), nothing changed.
--
-- 5. THE ANSWER. `epigraph.document_narrowing_report`, a setting of the transaction: per
--    document `paper_id`, `outcome` (`returned` or `kept`) and `why`. The same goes to
--    the audit log as `paper.narrowed`. A preview runs the act and is rolled back; its row
--    carries `rehearsal`, with which no transaction commits (516, AGM13).
--
-- WHO MAY SAY THAT AN ACT OPENED A DOCUMENT. The two event types become the definers', as
-- 516 did for the author rows, and rows that were there before are not believed
-- (`share_settings.paper_events_trusted_from`, `paper_events_untrusted`): a document opened
-- before this migration stays where it is.
--
-- WHAT CHANGES IN THE FOUR FUNCTIONS. `epigraph_narrow_claims` (569's body) and
-- `epigraph_lock_claims_for_narrowing` (545) call the new steps;
-- `epigraph_author_take_back_candidates` and `epigraph_narrow_act_authors` (516) take the
-- documents that went back as one more argument. Each definition is read, the statements
-- replaced and the result compared with the expected one, as 545 does.
--
-- GUARD: refuses (55000) over any other body of the four. A later migration that re-states
-- one of them starts from the body this file leaves.
--
-- DEPLOY: after 569, in the same run. No order against the binaries: an older one does not
-- say which documents went back. No row of `papers` changes when it is applied.
--
-- UNDO: docs/runbooks/570-undo.sql, BEFORE 569-undo.sql.
SET LOCAL lock_timeout = '3s';
SELECT pg_catalog.set_config('row_security', 'on', true);

DO $$
BEGIN
    IF pg_catalog.row_security_active('public.security_events')
       AND NOT public.epigraph_bypass() THEN
        RAISE EXCEPTION '570: role % does not read every row of security_events, so it cannot '
                        'tell which were there before; nothing was changed', current_user
            USING ERRCODE = '42501',
                  HINT = 'Run as a superuser or as a role that reads every row.';
    END IF;
END $$;

-- ===================================================================
-- A. WHICH ACT OPENED A DOCUMENT
-- ===================================================================
-- `share_settings` before `security_events`: a take-back reads them in that order.
ALTER TABLE public.share_settings
    ADD COLUMN paper_events_trusted_from timestamptz NOT NULL DEFAULT pg_catalog.now(),
    ADD COLUMN paper_events_untrusted uuid[] NOT NULL DEFAULT ARRAY[]::uuid[];
COMMENT ON COLUMN public.share_settings.paper_events_trusted_from IS
    'Migration 570: paper.* audit rows dated before it take no document back.';
COMMENT ON COLUMN public.share_settings.paper_events_untrusted IS
    'Migration 570: the paper.* audit rows that were there before it with a later date; they '
    'take no document back either.';

CREATE POLICY security_events_paper_act_privileged ON public.security_events
    AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (
        lower(btrim(event_type)) NOT IN ('paper.widened', 'paper.narrowed')
        OR ((SELECT public.epigraph_bypass()) AND created_at = pg_catalog.now())
        OR ((SELECT public.epigraph_definer_bypass()) AND created_at = pg_catalog.now()));

-- What was there before it. The policy's lock is held, so no row is being written now that
-- this would miss.
UPDATE public.share_settings SET paper_events_untrusted = ARRAY(
    SELECT s.id FROM public.security_events s
     WHERE s.event_type IN ('paper.widened', 'paper.narrowed')
       AND s.created_at >= pg_catalog.now()
     ORDER BY s.id);

CREATE CONSTRAINT TRIGGER security_events_document_narrowing_rehearsal
    AFTER INSERT ON public.security_events
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    WHEN (NEW.event_type = 'paper.narrowed' AND NEW.details ? 'rehearsal')
    EXECUTE FUNCTION public.epigraph_narrowing_rehearsal_ends();

-- One row per document: the group it returns to, the team it is shared with now (NULL:
-- it is public) and the act that opened it. The arguments are 516's: `p_from` and
-- `p_to_groups` run along `p_claims`. The log is read once, and only when there is a
-- document to ask about.
CREATE FUNCTION public.epigraph_paper_take_back_candidates(
    p_claims uuid[], p_from uuid[], p_to_groups uuid[], p_to text)
RETURNS TABLE (paper_id uuid, to_group uuid, wide uuid, widened_event uuid,
               widened_at timestamptz)
LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
    WITH c AS (
        SELECT u.id, CASE WHEN p_to = 'private' THEN u.f END AS wide, u.t AS home
          FROM unnest(p_claims, p_from, p_to_groups) u(id, f, t)
    ), doc AS MATERIALIZED (
        SELECT DISTINCT p.id, c.wide, c.home
          FROM c
          JOIN public.edges l ON l.target_id = c.id AND l.target_type = 'claim'
                             AND l.source_type = 'paper'
          JOIN public.papers p ON p.id = l.source_id
                              AND CASE WHEN c.wide IS NULL
                                       THEN p.visibility::text = 'public'
                                            AND p.owner_group_id = c.home
                                       ELSE p.visibility::text = 'group'
                                            AND p.owner_group_id = c.wide END
    ), ids AS MATERIALIZED (
        SELECT jsonb_object_agg(doc.id::text, 1) AS j FROM doc
    ), log AS MATERIALIZED (
        SELECT s.id, s.event_type, s.created_at, s.details
          FROM public.security_events s
          JOIN public.share_settings t ON s.created_at >= t.paper_events_trusted_from
                                      AND s.id <> ALL (t.paper_events_untrusted)
         WHERE (SELECT ids.j FROM ids) IS NOT NULL
           AND s.event_type IN ('paper.widened', 'paper.narrowed') AND s.success
    ), opened AS (
        SELECT x.id AS paper, l.id AS event, l.created_at,
               l.details ->> 'to_group_id' AS wide, l.details -> 'from_group_ids' AS homes
          FROM log l
          CROSS JOIN LATERAL jsonb_array_elements_text(
              CASE WHEN jsonb_typeof(l.details -> 'papers_widened') = 'array'
                   THEN l.details -> 'papers_widened' ELSE '[]'::jsonb END) x(id)
         WHERE l.event_type = 'paper.widened' AND (SELECT ids.j FROM ids) ? x.id
    ), undone AS (
        SELECT x.r ->> 'paper_id' AS paper, x.r ->> 'widened_event' AS event
          FROM log l
          CROSS JOIN LATERAL jsonb_array_elements(
              CASE WHEN jsonb_typeof(l.details -> 'returned') = 'array'
                   THEN l.details -> 'returned' ELSE '[]'::jsonb END) x(r)
         WHERE l.event_type = 'paper.narrowed'
    )
    SELECT DISTINCT ON (d.id) d.id, d.home, d.wide, o.event, o.created_at
      FROM doc d
      JOIN opened o ON o.paper = d.id::text AND o.wide IS NOT DISTINCT FROM d.wide::text
                   AND o.homes @> jsonb_build_array(d.home)
     WHERE NOT EXISTS (SELECT 1 FROM undone u
                        WHERE u.paper = o.paper AND u.event = o.event::text)
     ORDER BY d.id, o.created_at DESC, o.event, d.home
$$;

-- ===================================================================
-- B. THE LOCKS
-- ===================================================================
CREATE FUNCTION public.epigraph_lock_documents_for_narrowing(
    p_claims uuid[], p_author_groups uuid[], p_documents uuid[])
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_was text := pg_catalog.current_setting('lock_timeout');
    v_own integer := (SELECT s.setting::integer FROM pg_catalog.pg_settings s
                       WHERE s.name = 'lock_timeout');
    v_until timestamptz := pg_catalog.clock_timestamp()
        + CASE WHEN v_own > 0 THEN LEAST(v_own, 5000) ELSE 5000 END * interval '1 millisecond';
    v_turn timestamptz;
    v_id uuid;
BEGIN
    IF COALESCE(cardinality(p_documents), 0) = 0 THEN
        PERFORM public.epigraph_lock_claims_for_audience_change(
            p_claims, p_claims, p_author_groups => p_author_groups);
        RETURN;
    END IF;
    LOOP
        -- One turn: the claims go with it when a document is busy.
        BEGIN
            -- What is left of the time is the limit for the claims.
            PERFORM pg_catalog.set_config('lock_timeout', GREATEST(1, ceil(1000 * extract(
                epoch FROM v_until - pg_catalog.clock_timestamp())))::bigint || 'ms', true);
            PERFORM public.epigraph_lock_claims_for_audience_change(
                p_claims, p_claims, p_author_groups => p_author_groups);
            -- Before the documents, as a publish has them, in 452's order. Under
            -- `deadlock_timeout`'s default of 1s.
            PERFORM pg_catalog.set_config('lock_timeout', '400ms', true);
            PERFORM 1 FROM public.readable_set_epochs s
              WHERE s.owner_group_id = '00000000-0000-0000-0000-000000000000'::uuid
                 OR s.owner_group_id IN (SELECT p.owner_group_id FROM public.papers p
                                          WHERE p.id = ANY (p_documents))
              ORDER BY s.owner_group_id FOR NO KEY UPDATE;
            PERFORM pg_catalog.set_config('lock_timeout', v_was, true);
            v_turn := pg_catalog.clock_timestamp() + interval '400 milliseconds';
            FOR v_id IN SELECT x.id FROM unnest(p_documents) x(id) ORDER BY x.id LOOP
                LOOP
                    PERFORM 1 FROM public.papers p WHERE p.id = v_id FOR UPDATE SKIP LOCKED;
                    EXIT WHEN FOUND;
                    IF pg_catalog.clock_timestamp() >= v_turn THEN
                        -- Raises when it is busy; no row: deleted meanwhile.
                        PERFORM 1 FROM public.papers p WHERE p.id = v_id FOR UPDATE NOWAIT;
                        EXIT;
                    END IF;
                    PERFORM pg_catalog.pg_sleep(0.005);
                END LOOP;
            END LOOP;
            RETURN;
        EXCEPTION WHEN lock_not_available THEN
            IF pg_catalog.clock_timestamp() >= v_until THEN
                RAISE EXCEPTION 'VIS04: other writes are using these claims or links to them; '
                                'nothing was changed, retry'
                    USING ERRCODE = '40001';
            END IF;
        END;
        PERFORM pg_catalog.pg_sleep(0.02);
    END LOOP;
END $$;

-- ===================================================================
-- C. THE STEP
-- ===================================================================
-- After the claims are back and before the authors: each document in a subtransaction of
-- its own, so one that stays is as it was. Returns the documents that went back.
CREATE FUNCTION public.epigraph_narrow_act_papers(
    p_claims uuid[], p_from uuid[], p_to_groups uuid[], p_to text, p_reason text)
RETURNS uuid[]
LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
SET jit = off AS $$
DECLARE
    r record;
    v_why text;
    v_constraint text;
    v_authors uuid[];
    v_ids uuid[] := ARRAY[]::uuid[];
    v_returned jsonb := '[]'::jsonb;
    v_out jsonb := '[]'::jsonb;
BEGIN
    FOR r IN SELECT * FROM public.epigraph_paper_take_back_candidates(
                 p_claims, p_from, p_to_groups, p_to) d ORDER BY d.paper_id
    LOOP
        -- Held already, but for one that a link written meanwhile added.
        PERFORM 1 FROM public.papers p WHERE p.id = r.paper_id FOR UPDATE SKIP LOCKED;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'VIS04: other writes are using these claims or links to them; '
                            'nothing was changed, retry'
                USING ERRCODE = '40001';
        END IF;
        v_why := NULL;
        IF EXISTS (SELECT 1 FROM public.paper_ingest_records i
                    WHERE i.paper_id = r.paper_id AND i.ingested_at >= r.widened_at
                      AND NOT public.epigraph_reads_group(i.ingested_by, r.to_group))
           OR EXISTS (SELECT 1 FROM public.paper_merges m
                       WHERE m.merged_into = r.paper_id AND m.reverted_at IS NULL
                         AND m.from_group_id <> r.to_group)
           -- Its links with experiments, results, analyses and agents. The claims are back,
           -- and what follows them (426, 472) with them.
           OR EXISTS (
               SELECT 1 FROM (
                   SELECT e.target_id AS id, e.target_type AS kind, e.relationship, e.created_at
                     FROM public.edges e
                    WHERE e.source_type = 'paper' AND e.source_id = r.paper_id
                   UNION ALL
                   SELECT e.source_id, e.source_type, e.relationship, e.created_at
                     FROM public.edges e
                    WHERE e.target_type = 'paper' AND e.target_id = r.paper_id) o
                WHERE CASE
                    WHEN o.kind IN ('experiment', 'experiment_result', 'analysis') THEN EXISTS (
                        SELECT 1 FROM public.epigraph_node_tenancy(o.id, o.kind) t
                         WHERE t.v = 'public' OR t.g IS DISTINCT FROM r.to_group)
                    WHEN o.kind = 'agent' THEN
                        lower(o.relationship) <> 'author_replacement'
                        AND lower(o.relationship) <> ALL (public.epigraph_author_credit_names())
                        AND NOT (o.relationship = 'processed_by'
                                 AND (o.created_at < r.widened_at
                                      OR public.epigraph_reads_group(o.id, r.to_group)))
                    ELSE false END)
        THEN
            v_why := 'still_referenced';
        ELSE
            IF r.wide IS NOT NULL AND v_authors IS NULL THEN
                -- The authors the share opened, who are asked next.
                v_authors := ARRAY(
                    SELECT a.agent_id FROM public.epigraph_author_take_back_candidates(
                        p_claims, p_from, p_to_groups, p_to) a WHERE a.stays IS NULL);
            END IF;
            BEGIN
                IF r.wide IS NULL THEN
                    -- 406's guard counts what still relies on it.
                    UPDATE public.papers p SET visibility = 'group' WHERE p.id = r.paper_id;
                ELSE
                    PERFORM pg_catalog.set_config(
                        'epigraph.paper_widening_act',
                        pg_catalog.pg_current_xact_id()::text || ':' || r.paper_id::text, true);
                    UPDATE public.papers p SET owner_group_id = r.to_group
                     WHERE p.id = r.paper_id;
                    PERFORM pg_catalog.set_config('epigraph.paper_widening_act', '', true);
                    IF public.epigraph_paper_foreign_references(r.paper_id, r.to_group)
                       > (SELECT count(*) FROM public.edges e
                           WHERE e.source_type = 'agent' AND e.source_id = ANY (v_authors)
                             AND e.target_type = 'paper' AND e.target_id = r.paper_id
                             AND e.declared_owner_group_id IS NULL
                             AND e.owner_group_id IN (r.wide, r.to_group)
                             AND COALESCE(e.co_owner_group_id, r.to_group) IN (r.wide, r.to_group)
                             AND (e.owner_group_id <> r.to_group
                                  OR e.co_owner_group_id <> r.to_group)) THEN
                        RAISE EXCEPTION 'PTN01: still referenced outside the group'
                            USING ERRCODE = '42501';
                    END IF;
                END IF;
            EXCEPTION
                WHEN insufficient_privilege THEN
                    IF SQLERRM NOT LIKE 'PTN01%' THEN RAISE; END IF;
                    v_why := 'still_referenced';
                WHEN unique_violation THEN
                    GET STACKED DIAGNOSTICS v_constraint = CONSTRAINT_NAME;
                    IF v_constraint <> 'papers_document_key_scope_key' THEN RAISE; END IF;
                    v_why := 'newer_copy';
            END;
        END IF;
        IF v_why IS NULL THEN
            v_ids := v_ids || r.paper_id;
            v_returned := v_returned || jsonb_build_array(jsonb_build_object(
                'paper_id', r.paper_id, 'widened_event', r.widened_event));
        END IF;
        v_out := v_out || jsonb_build_array(jsonb_strip_nulls(jsonb_build_object(
            'paper_id', r.paper_id, 'why', v_why,
            'outcome', CASE WHEN v_why IS NULL THEN 'returned' ELSE 'kept' END)));
    END LOOP;
    IF v_out = '[]'::jsonb THEN
        RETURN v_ids;
    END IF;
    PERFORM pg_catalog.set_config('epigraph.document_narrowing_report', v_out::text, true);
    INSERT INTO public.security_events (event_type, agent_id, success, details)
    VALUES ('paper.narrowed', public.epigraph_principal_id(), true,
            jsonb_build_object('claim_ids', to_jsonb(p_claims), 'to', p_to,
                               'reason', p_reason, 'documents', v_out,
                               'returned', v_returned,
                               'migration', 570, 'session_user', session_user::text)
            || CASE WHEN public.epigraph_narrowing_rehearsed()
                    THEN '{"rehearsal": true}'::jsonb ELSE '{}'::jsonb END);
    RETURN v_ids;
END $$;

-- ===================================================================
-- D. THE FOUR FUNCTIONS THAT CALL THEM
-- ===================================================================
DO $do$
DECLARE
    r record;
    v_md5 text;
    v_def text;
BEGIN
    FOR r IN SELECT * FROM (VALUES
        ('public.epigraph_author_take_back_candidates(uuid[], uuid[], uuid[], text)',
         '37ecd48c9baba0ecdf00166892fd9dc7'),
        ('public.epigraph_narrow_act_authors(uuid[], uuid[], uuid[], text, text, uuid[])',
         '855349984f39924856457501cd52c1fa'),
        ('public.epigraph_lock_claims_for_narrowing(uuid[], text, uuid[], uuid, boolean)',
         'd95fabaf21f90800c3a76d26bf19d17b'),
        ('public.epigraph_narrow_claims(uuid[], text, text)',
         '8c79e3e18fce4690e45f3ea17a54c739')) x(fn, was)
    LOOP
        SELECT md5(p.prosrc) INTO v_md5 FROM pg_catalog.pg_proc p
         WHERE p.oid = to_regprocedure(r.fn);
        IF v_md5 IS DISTINCT FROM r.was THEN
            RAISE EXCEPTION '570: % (prosrc md5 %) is not the body this file edits; edit the present body in a later '
                            'migration instead. Nothing was changed', r.fn, COALESCE(v_md5, '(absent)')
                USING ERRCODE = '55000';
        END IF;
    END LOOP;

    -- epigraph_author_take_back_candidates
    v_def := pg_catalog.pg_get_functiondef(to_regprocedure('public.epigraph_author_take_back_candidates(uuid[], uuid[], uuid[], text)'));
    v_def := replace(v_def, 'epigraph_author_take_back_candidates(p_claims uuid[], p_from uuid[], p_to_groups uuid[], p_to text)',
                     'epigraph_author_take_back_candidates(p_claims uuid[], p_from uuid[], p_to_groups uuid[], p_to text, p_documents uuid[] DEFAULT NULL::uuid[])');
    v_def := replace(v_def, $old$    ), credited AS (
$old$, $new$    ), going AS (
        -- 570: the documents that went back, or before that is known, all that may.
        SELECT COALESCE(p_documents, ARRAY(
                   SELECT d.paper_id FROM public.epigraph_paper_take_back_candidates(
                       p_claims, p_from, p_to_groups, p_to) d WHERE p_documents IS NULL)) AS ids
    ), credited AS (
$new$);
    v_def := replace(v_def, $old$        SELECT e.source_id, c.wide, c.home, true
          FROM c
$old$, $new$        SELECT e.source_id, c.wide, c.home, p.id <> ALL (going.ids)
          FROM c
          CROSS JOIN going
$new$);
    v_def := replace(v_def, $old$          JOIN public.papers p ON p.id = l.source_id
                              AND CASE WHEN c.wide IS NULL THEN p.visibility::text = 'public'
                                       ELSE p.visibility::text = 'group'
                                            AND p.owner_group_id = c.wide END
$old$, $new$          JOIN public.papers p ON p.id = l.source_id
                              AND (p.id = ANY (going.ids)
                                   OR CASE WHEN c.wide IS NULL THEN p.visibility::text = 'public'
                                           ELSE p.visibility::text = 'group'
                                                AND p.owner_group_id = c.wide END)
$new$);
    DROP FUNCTION public.epigraph_author_take_back_candidates(uuid[], uuid[], uuid[], text);
    EXECUTE v_def;

    -- epigraph_narrow_act_authors
    v_def := pg_catalog.pg_get_functiondef(to_regprocedure('public.epigraph_narrow_act_authors(uuid[], uuid[], uuid[], text, text, uuid[])'));
    v_def := replace(v_def, 'epigraph_narrow_act_authors(p_claims uuid[], p_from uuid[], p_to_groups uuid[], p_to text, p_reason text, p_locked uuid[])',
                     'epigraph_narrow_act_authors(p_claims uuid[], p_from uuid[], p_to_groups uuid[], p_to text, p_reason text, p_locked uuid[], p_documents uuid[])');
    v_def := replace(v_def, $old$                p_claims, p_from, p_to_groups, p_to)
        ), opened AS ($old$, $new$                p_claims, p_from, p_to_groups, p_to, p_documents)
        ), opened AS ($new$);
    DROP FUNCTION public.epigraph_narrow_act_authors(uuid[], uuid[], uuid[], text, text, uuid[]);
    EXECUTE v_def;

    -- epigraph_lock_claims_for_narrowing
    v_def := pg_catalog.pg_get_functiondef(to_regprocedure('public.epigraph_lock_claims_for_narrowing(uuid[], text, uuid[], uuid, boolean)'));
    v_def := replace(v_def, $old$    PERFORM public.epigraph_lock_claims_for_audience_change(
        v_claims, v_claims, p_author_groups => v_groups);
$old$, $new$    -- 570: and the documents that may go back with them.
    PERFORM public.epigraph_lock_documents_for_narrowing(v_claims, v_groups,
        CASE WHEN p_person THEN ARRAY(
            SELECT d.paper_id FROM public.epigraph_paper_take_back_candidates(
                v_claims, v_from, v_to, p_to) d ORDER BY d.paper_id) END);
$new$);
    EXECUTE v_def;

    -- epigraph_narrow_claims
    v_def := pg_catalog.pg_get_functiondef(to_regprocedure('public.epigraph_narrow_claims(uuid[], text, text)'));
    v_def := replace(v_def, $old$    v_links uuid[];  -- 545
BEGIN
$old$, $new$    v_links uuid[];  -- 545
    v_documents uuid[];  -- 570
BEGIN
$new$);
    v_def := replace(v_def, $old$    PERFORM pg_catalog.set_config('epigraph.author_narrowing_report', '', true);  -- 516
$old$, $new$    PERFORM pg_catalog.set_config('epigraph.author_narrowing_report', '', true);  -- 516
    PERFORM pg_catalog.set_config('epigraph.document_narrowing_report', '', true);  -- 570
$new$);
    v_def := replace(v_def, $old$    -- 516: the author records the caller's group had opened follow the claims back.
    PERFORM public.epigraph_narrow_act_authors(
        v_cls_ids, v_cls_own, v_cls_tgt, p_to, p_reason, v_authors);
$old$, $new$    -- 570: the documents an act had opened with the claims go back first.
    v_documents := public.epigraph_narrow_act_papers(
        v_cls_ids, v_cls_own, v_cls_tgt, p_to, p_reason);
    -- 516: the author records the caller's group had opened follow the claims back.
    PERFORM public.epigraph_narrow_act_authors(
        v_cls_ids, v_cls_own, v_cls_tgt, p_to, p_reason, v_authors, v_documents);
$new$);
    EXECUTE v_def;

    IF (SELECT md5(p.prosrc) FROM pg_catalog.pg_proc p WHERE p.oid = to_regprocedure('public.epigraph_author_take_back_candidates(uuid[], uuid[], uuid[], text, uuid[])')) IS DISTINCT FROM '4656ff8d45e9c7a0b9c50a21a6c85a54'
       OR (SELECT md5(p.prosrc) FROM pg_catalog.pg_proc p WHERE p.oid = to_regprocedure('public.epigraph_narrow_act_authors(uuid[], uuid[], uuid[], text, text, uuid[], uuid[])')) IS DISTINCT FROM 'e771f5b3d1c2f80d6d46a8bf1c2ef76e'
       OR (SELECT md5(p.prosrc) FROM pg_catalog.pg_proc p WHERE p.oid = to_regprocedure('public.epigraph_lock_claims_for_narrowing(uuid[], text, uuid[], uuid, boolean)')) IS DISTINCT FROM '5ca381b4000dacf41e1d59e8c8ed0be6'
       OR (SELECT md5(p.prosrc) FROM pg_catalog.pg_proc p WHERE p.oid = to_regprocedure('public.epigraph_narrow_claims(uuid[], text, text)')) IS DISTINCT FROM '56ec5735b2269d8e6cf64de81f3bcec3' THEN
        RAISE EXCEPTION '570: an edited body is not the expected one; nothing was changed'
            USING ERRCODE = '55000';
    END IF;
END $do$;

-- ===================================================================
-- E. OWNERSHIP AND GRANTS
-- ===================================================================
DO $$
DECLARE f text;
BEGIN
    FOREACH f IN ARRAY ARRAY[
        'epigraph_paper_take_back_candidates(uuid[], uuid[], uuid[], text)',
        'epigraph_lock_documents_for_narrowing(uuid[], uuid[], uuid[])',
        'epigraph_narrow_act_papers(uuid[], uuid[], uuid[], text, text)',
        'epigraph_author_take_back_candidates(uuid[], uuid[], uuid[], text, uuid[])',
        'epigraph_narrow_act_authors(uuid[], uuid[], uuid[], text, text, uuid[], uuid[])'] LOOP
        IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_maintenance') THEN
            EXECUTE 'ALTER FUNCTION public.' || f || ' OWNER TO epigraph_maintenance';
        END IF;
        EXECUTE 'REVOKE EXECUTE ON FUNCTION public.' || f || ' FROM PUBLIC';
        IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app') THEN
            EXECUTE 'REVOKE EXECUTE ON FUNCTION public.' || f || ' FROM epigraph_app';
        END IF;
    END LOOP;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; these functions stay '
                     'owned by the migration runner.';
    END IF;
END $$;
