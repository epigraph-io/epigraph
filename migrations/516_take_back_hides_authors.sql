-- 516_take_back_hides_authors.sql: taking back a publication or a share hides the
-- author names it had shown, unless something else still names them to that
-- audience.
--
-- Since 476 publicizing or sharing claims takes their author records (and the
-- organizations those are affiliated with) along. `epigraph_narrow_claims` took the
-- claims back and left the records, so a name stayed readable with nothing left
-- that showed why.
--
-- ===================================================================
-- 1. WHAT GOES BACK
--
-- A record credited on a narrowed claim, or an organization such a record is
-- affiliated with, that an ACT took out of the group the claim returns to, and that
-- is where that act put it. A record that was public from the start (a public
-- ingest) never moves here, and neither does one an act opened before this
-- migration (section 2); neither is in the answer.
--
-- `why` of a record that stays:
--   still_named   something outside the group names it: 475's
--                 `epigraph_agent_foreign_references`, asked by 475's own guard for a
--                 public record. A public document that lists it, another public
--                 claim, another group's work, a link to a person, a merge of another
--                 group's record into it. The reason is given in one word on purpose:
--                 which of them it is may be another group's private matter.
--   principal     it is no plain author record any more (475's rule)
-- An edge declared private to another group (450) names the record outside its group,
-- so it is `still_named`. A move re-points no edge, and only that can leave a
-- declaration without room (470's TEN09).
--
-- Somebody listed only on a DOCUMENT of these claims that this audience still reads
-- (section 4), and that person's organizations, are in the answer too when the group
-- opened their record: `still_named`. They are not asked and not locked.
--
-- An AFFILIATION that the act itself opened keeps neither end: the two name each
-- other and nothing else would. It closes with its author. An ORGANIZATION is asked
-- after all authors and stays while one of those affiliations is of an author still
-- credited on work of the group that this audience reads (the group's public work;
-- for a team, the team's); otherwise they close and it goes back. That covers the
-- authors who are public themselves, whom a provenance report credits.
--
-- Merges are not reverted and marks are not touched. A record merged into another
-- one stays merged; the record it was merged into goes back only when everything
-- merged into it came from the same group, whose revert then finds every row in the
-- group it expects.
--
-- ===================================================================
-- 2. THE GROUP KEY
--
-- A group's ingest finds its author by `agents.scoped_name_key`, which a public row
-- may not have (405) and which SQL cannot compute. So a widening act's move leaves
-- one unattributed `author.scope_left` audit row with the group and the key (a
-- trigger; only the maintenance role and administrators read it), and the way back
-- restores the key. When the group has made a newer record with that key meanwhile,
-- the old one gets a key of its own instead, and the group's next ingest of that
-- author on another document finds the newer one.
--
-- WHICH ROWS COUNT. The policy of section A leaves the three `author.*` types to the
-- definers, each row dated by its transaction. Only rows written under it are read:
-- not one dated before it (`share_settings.author_events_trusted_from`), and not one
-- that was there already with a later date (`author_events_untrusted`, their ids).
-- A date after `now()` alone says nothing: an act that began after this one and ended
-- while it waited for a lock has one. So what an act opened before this migration
-- stays open after a take-back; an operator's `scope-authors` can put it back. A row of
-- another shape than the definers write is skipped, never an error.
--
-- ===================================================================
-- 3. LOCKS
--
-- Nothing here runs for a claim without such an author. Otherwise, after the
-- claims' row locks (the order of 479) and before the first edge is written:
--   1. the rows of `readable_set_epochs` that the narrowing will write (452), in
--      452's order. A publication holds the public one from its first statement and
--      writes edges after it, so whoever wants both takes these first;
--   2. `edges` against writers (475 asks this of every writer of an author's scope:
--      an edge written meanwhile would read the record as public);
--   3. the records, without waiting.
-- `edges` is waited for in turns of 0.4 seconds, and a turn that fails gives the
-- epoch rows back before the next. So a transaction that has written an edge and
-- then needs an epoch row (a merge, its revert, an operator's repair, an edge made
-- private) goes first and is never the one a deadlock ends. After 3 seconds: AGM12,
-- nothing was changed, retry. Edge writes wait until the act ends.
-- What remains: a transaction that wrote an edge and then changes one of the very
-- claims being taken back can meet the act in a deadlock (40P01, a retry as in 476).
--
-- A REHEARSAL (`epigraph.narrowing_rehearsal`, which the server sets for `dry_run`
-- and rolls back) takes neither 1 nor 2 and holds up nobody else's edges: it says
-- what the act would do on what is committed as it runs. It cannot be committed: its
-- `author.narrowed` row is marked and a deferred trigger refuses the commit (AGM13),
-- whoever set the setting.
--
-- ===================================================================
-- 4. LIMITS
--
--   * A DOCUMENT that was published or shared with its claims stays so (406), and
--     goes on naming the authors it lists.
--   * What stays is not asked again when the last other thing that names it goes,
--     unless that is itself taken back from the same group.
--   * An administrator's narrowing (`restrict-claims`, a visibility plan) moves no
--     author.
--   * HOW LONG EDGE WRITES WAIT grows with the claims and with the authors' edges:
--     500 claims with 150 authors and 1,600 edges hold them up for about 3 seconds on
--     a test database. Each edge costs a few triggers and there is nothing left that
--     could be done before the lock; take fewer claims at a time where that matters.
--
-- DEPLOY ORDER: none against the binaries. An older binary's take-back hides the
-- names as well and does not list them.
-- UNDO: docs/runbooks/516-undo.sql, before the undos of 476, 475 and 455.
SET LOCAL lock_timeout = '3s';
-- 001's dump header leaves `row_security = off` on a runner session, under which a
-- read by a role that row security applies to would raise.
SELECT pg_catalog.set_config('row_security', 'on', true);

DO $$
DECLARE v_src text;
BEGIN
    SELECT p.prosrc INTO v_src FROM pg_catalog.pg_proc p
     WHERE p.oid = pg_catalog.to_regprocedure('public.epigraph_narrow_claims(uuid[], text, text)');
    IF v_src IS NULL OR pg_catalog.md5(v_src) <> '20461e32e7b0904e52973dc4fe19cfa5' THEN
        RAISE EXCEPTION '516: epigraph_narrow_claims is absent or its body is not the one this '
                        'migration was written over; nothing was changed'
            USING ERRCODE = '55000';
    END IF;
    IF pg_catalog.row_security_active('public.security_events')
       AND NOT public.epigraph_bypass() THEN
        RAISE EXCEPTION '516: role % does not read every row of security_events, so it cannot '
                        'tell which were there before; nothing was changed', current_user
            USING ERRCODE = '42501',
                  HINT = 'Run as a superuser or as a role that reads every row.';
    END IF;
    IF pg_catalog.to_regclass('public.agent_merges') IS NULL THEN
        RAISE EXCEPTION '516: migration 476 is not in place; nothing was changed'
            USING ERRCODE = '55000';
    END IF;
END $$;

-- ===================================================================
-- A. WHERE A WIDENED RECORD CAME FROM
-- ===================================================================
-- The three event types are the definers': 077's append policy would let a session
-- write one of its own (the pattern of 396).
CREATE POLICY security_events_author_act_privileged ON public.security_events
    AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (
        lower(btrim(event_type)) NOT IN ('author.widened', 'author.narrowed',
                                         'author.scope_left')
        OR ((SELECT public.epigraph_bypass()) AND created_at = pg_catalog.now())
        OR ((SELECT public.epigraph_definer_bypass()) AND created_at = pg_catalog.now()));

-- What was there before it (header, section 2). The policy's lock is held, so no row
-- is being written now that this would miss.
ALTER TABLE public.share_settings
    ADD COLUMN author_events_trusted_from timestamptz NOT NULL DEFAULT pg_catalog.now(),
    ADD COLUMN author_events_untrusted uuid[] NOT NULL DEFAULT ARRAY[]::uuid[];
COMMENT ON COLUMN public.share_settings.author_events_trusted_from IS
    'Migration 516: author.* audit rows dated before it take no author record back.';
COMMENT ON COLUMN public.share_settings.author_events_untrusted IS
    'Migration 516: the author.* audit rows that were there before it with a later date; '
    'they take no author record back either.';
UPDATE public.share_settings SET author_events_untrusted = ARRAY(
    SELECT s.id FROM public.security_events s
     WHERE s.event_type IN ('author.widened', 'author.narrowed', 'author.scope_left')
       AND s.created_at >= pg_catalog.now()
     ORDER BY s.id);

-- Fires inside 476's `epigraph_author_set_scope` frame, which declares the move; an
-- operator's own change of the column is not an act's and leaves no row.
CREATE FUNCTION public.epigraph_agent_scope_left() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF COALESCE(pg_catalog.current_setting('epigraph.author_widening_act', true)
                    = pg_catalog.pg_current_xact_id()::text || ':' || NEW.id::text, false) THEN
        INSERT INTO public.security_events (event_type, agent_id, success, details)
        VALUES ('author.scope_left', NULL, true, jsonb_build_object(
            'node', NEW.id, 'from_group_id', OLD.scope_group_id,
            'to_group_id', NEW.scope_group_id,
            'scoped_name_key', encode(OLD.scoped_name_key, 'hex'), 'migration', 516));
    END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER agents_scope_left
    AFTER UPDATE OF scope_group_id ON public.agents
    FOR EACH ROW
    WHEN (OLD.scope_group_id IS NOT NULL
          AND OLD.scope_group_id IS DISTINCT FROM NEW.scope_group_id)
    EXECUTE FUNCTION public.epigraph_agent_scope_left();

-- ===================================================================
-- B. WHICH RECORDS MAY GO BACK
-- ===================================================================
-- One row per record: the group it returns to and its key there (NULL: not kept).
-- `stays`: why it is only listed (header, section 1), NULL for one to be asked.
-- `p_from` and `p_to_groups` run along `p_claims`: each claim's group before the
-- narrowing and after it.
CREATE FUNCTION public.epigraph_author_take_back_candidates(
    p_claims uuid[], p_from uuid[], p_to_groups uuid[], p_to text)
RETURNS TABLE (agent_id uuid, to_group uuid, scoped_key bytea, organisation boolean, stays text)
LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
    WITH c AS (
        SELECT u.id, CASE WHEN p_to = 'private' THEN u.f END AS wide, u.t AS home
          FROM unnest(p_claims, p_from, p_to_groups) u(id, f, t)
    ), credited AS (
        SELECT e.source_id AS id, c.wide, c.home, false AS listed
          FROM c JOIN public.edges e ON e.target_id = c.id AND e.target_type = 'claim'
         WHERE e.source_type = 'agent' AND lower(e.relationship) IN ('asserts', 'authored')
        UNION
        SELECT e.target_id, c.wide, c.home, false
          FROM c JOIN public.edges e ON e.source_id = c.id AND e.source_type = 'claim'
         WHERE e.target_type = 'agent' AND lower(e.relationship) = 'attributed_to'
        UNION
        -- Listed on a document of the claim that the wider audience still reads.
        SELECT e.source_id, c.wide, c.home, true
          FROM c
          JOIN public.edges l ON l.target_id = c.id AND l.target_type = 'claim'
                             AND l.source_type = 'paper'
          JOIN public.papers p ON p.id = l.source_id
                              AND CASE WHEN c.wide IS NULL THEN p.visibility::text = 'public'
                                       ELSE p.visibility::text = 'group'
                                            AND p.owner_group_id = c.wide END
          JOIN public.edges e ON e.target_id = p.id AND e.target_type = 'paper'
         WHERE e.source_type = 'agent' AND lower(e.relationship) = 'authored'
    ), near AS (
        SELECT * FROM credited
        UNION
        SELECT e.target_id, k.wide, k.home, k.listed
          FROM credited k JOIN public.edges e ON e.source_id = k.id AND e.source_type = 'agent'
         WHERE e.target_type = 'agent' AND lower(e.relationship) = 'affiliated_with'
    ), node AS MATERIALIZED (
        SELECT a.id, n.wide, n.home, bool_and(n.listed) AS listed,
               COALESCE('organization' = ANY (a.labels) OR a.display_name LIKE 'org:%', false)
                   AS organisation
          FROM near n
          JOIN public.agents a ON a.id = n.id AND a.scope_group_id IS NOT DISTINCT FROM n.wide
         WHERE NOT EXISTS (SELECT 1 FROM public.agent_merges m
                            WHERE m.merged_agent_id = a.id AND m.reverted_at IS NULL)
         GROUP BY a.id, n.wide, n.home
    ), ids AS MATERIALIZED (
        SELECT COALESCE(jsonb_object_agg(node.id::text, 1), '{}'::jsonb) AS j FROM node
    ), moved AS MATERIALIZED (
        -- What put them where they are. The log is read once, whatever the number of
        -- records: under row security no index on `details` serves this.
        SELECT s.details ->> 'node' AS node, s.details ->> 'to_group_id' AS wide,
               s.details ->> 'from_group_id' AS home, s.details ->> 'scoped_name_key' AS key,
               s.created_at
          FROM public.security_events s
          JOIN public.share_settings t ON s.created_at >= t.author_events_trusted_from
                                      AND s.id <> ALL (t.author_events_untrusted)
         WHERE s.event_type = 'author.scope_left'
           AND (SELECT ids.j FROM ids) ? (s.details ->> 'node')
    )
    SELECT DISTINCT ON (n.id) n.id, n.home,
           CASE WHEN l.key ~ '^[0-9a-f]{64}$' THEN decode(l.key, 'hex') END, n.organisation,
           CASE WHEN n.listed THEN 'still_named' END
      FROM node n
      CROSS JOIN LATERAL (
          SELECT m.home, m.key FROM moved m
           WHERE m.node = n.id::text AND m.wide IS NOT DISTINCT FROM n.wide::text
           ORDER BY m.created_at DESC LIMIT 1) l
     WHERE l.home = n.home::text
     ORDER BY n.id, n.listed, n.home
$$;

-- For each record (`p_agents`, with the group it returns to in `p_homes`): its
-- affiliations, at either end, that a widening act from that group to where the
-- record is now opened, as that act's own answer lists them. One reading, as above.
CREATE FUNCTION public.epigraph_author_opened_affiliations(p_agents uuid[], p_homes uuid[])
RETURNS TABLE (agent_id uuid, edge_id uuid)
LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
    WITH link AS MATERIALIZED (
        SELECT a.id AS agent, a.scope_group_id AS wide, u.home, e.id
          FROM unnest(p_agents, p_homes) u(id, home)
          JOIN public.agents a ON a.id = u.id
          JOIN public.edges e ON e.source_type = 'agent' AND e.target_type = 'agent'
                             AND (e.source_id = a.id OR e.target_id = a.id)
         WHERE lower(e.relationship) = 'affiliated_with'
    ), ids AS MATERIALIZED (
        SELECT jsonb_object_agg(link.id::text, 1) AS j FROM link
    ), opened AS MATERIALIZED (
        SELECT o.id, s.details ->> 'to_group_id' AS wide, s.details -> 'from_group_ids' AS homes
          FROM public.security_events s
          JOIN public.share_settings t ON s.created_at >= t.author_events_trusted_from
                                      AND s.id <> ALL (t.author_events_untrusted)
          CROSS JOIN LATERAL jsonb_array_elements(
              CASE WHEN jsonb_typeof(s.details -> 'authors') = 'array'
                   THEN s.details -> 'authors' ELSE '[]'::jsonb END) x
          CROSS JOIN LATERAL jsonb_array_elements_text(
              CASE WHEN jsonb_typeof(x -> 'edges_opened') = 'array'
                   THEN x -> 'edges_opened' ELSE '[]'::jsonb END) o(id)
         WHERE (SELECT ids.j FROM ids) IS NOT NULL
           AND s.event_type = 'author.widened' AND s.success
           AND (SELECT ids.j FROM ids) ? o.id
    )
    SELECT DISTINCT l.agent, l.id FROM link l JOIN opened o ON o.id = l.id::text
     WHERE o.wide IS NOT DISTINCT FROM l.wide::text AND o.homes @> jsonb_build_array(l.home)
$$;

-- Whether an author at one of `p_edges` is still credited on work of the group that
-- the wider audience reads (section 1, an organization).
CREATE FUNCTION public.epigraph_affiliation_still_credited(
    p_edges uuid[], p_wide uuid, p_home uuid)
RETURNS boolean
LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
    WITH work AS (
        SELECT CASE WHEN c.source_id = e.source_id AND c.source_type = 'agent'
                    THEN c.target_id ELSE c.source_id END AS id,
               CASE WHEN c.source_id = e.source_id AND c.source_type = 'agent'
                    THEN c.target_type ELSE c.source_type END AS type
          FROM public.edges e
          JOIN public.edges c ON (c.source_type = 'agent' AND c.source_id = e.source_id
                                  AND c.target_type IN ('claim', 'paper'))
                              OR (c.target_type = 'agent' AND c.target_id = e.source_id
                                  AND c.source_type IN ('claim', 'paper'))
         WHERE e.id = ANY (p_edges)
           AND lower(c.relationship) = ANY (public.epigraph_author_credit_names())
           AND (c.valid_to IS NULL OR c.valid_to > now())
    )
    SELECT EXISTS (SELECT 1 FROM work w JOIN public.claims x ON x.id = w.id
                    WHERE w.type = 'claim' AND x.owner_group_id = COALESCE(p_wide, p_home)
                      AND x.visibility::text = CASE WHEN p_wide IS NULL THEN 'public' ELSE 'group' END)
        OR EXISTS (SELECT 1 FROM work w JOIN public.papers x ON x.id = w.id
                    WHERE w.type = 'paper' AND x.owner_group_id = COALESCE(p_wide, p_home)
                      AND x.visibility::text = CASE WHEN p_wide IS NULL THEN 'public' ELSE 'group' END)
$$;

-- ===================================================================
-- C. THE TWO STEPS OF THE NARROWING
-- ===================================================================
-- A rehearsal (header, section 3): the setting, and what keeps it from being an act.
CREATE FUNCTION public.epigraph_narrowing_rehearsed() RETURNS boolean
LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
    SELECT COALESCE(pg_catalog.current_setting('epigraph.narrowing_rehearsal', true) = 'on', false)
$$;
CREATE FUNCTION public.epigraph_narrowing_rehearsal_ends() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    RAISE EXCEPTION 'AGM13: a rehearsal of narrow_claims is rolled back, never committed; '
                    'nothing was changed'
        USING ERRCODE = '55000';
END $$;
CREATE CONSTRAINT TRIGGER security_events_narrowing_rehearsal
    AFTER INSERT ON public.security_events
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    WHEN (NEW.event_type = 'author.narrowed' AND NEW.details ? 'rehearsal')
    EXECUTE FUNCTION public.epigraph_narrowing_rehearsal_ends();

-- Before anything is written: the locks (header, section 3). Returns the records
-- to ask.
CREATE FUNCTION public.epigraph_narrow_act_authors_lock(
    p_claims uuid[], p_from uuid[], p_to_groups uuid[], p_to text)
RETURNS uuid[]
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_ids uuid[];
    v_was text := pg_catalog.current_setting('lock_timeout');
    v_until timestamptz := pg_catalog.clock_timestamp() + interval '3 seconds';
    v_rehearsed boolean := public.epigraph_narrowing_rehearsed();
    v_edges boolean := false;
BEGIN
    v_ids := ARRAY(SELECT c.agent_id FROM public.epigraph_author_take_back_candidates(
                       p_claims, p_from, p_to_groups, p_to) c WHERE c.stays IS NULL);
    IF v_ids = ARRAY[]::uuid[] THEN
        RETURN v_ids;
    END IF;
    LOOP
        -- What a failed turn has locked goes with its subtransaction.
        BEGIN
            IF NOT v_rehearsed THEN
                PERFORM pg_catalog.set_config('lock_timeout', GREATEST(1, ceil(1000 * extract(
                    epoch FROM v_until - pg_catalog.clock_timestamp())))::bigint || 'ms', true);
                PERFORM 1 FROM public.readable_set_epochs s
                  WHERE s.owner_group_id = ANY (p_from || p_to_groups
                            || '00000000-0000-0000-0000-000000000000'::uuid)
                  ORDER BY s.owner_group_id FOR NO KEY UPDATE;
                -- Under `deadlock_timeout`'s default of 1s.
                PERFORM pg_catalog.set_config('lock_timeout', '400ms', true);
                LOCK TABLE public.edges IN SHARE ROW EXCLUSIVE MODE;
                v_edges := true;
            END IF;
            PERFORM 1 FROM public.agents a WHERE a.id = ANY (v_ids)
              ORDER BY a.id FOR UPDATE NOWAIT;
            PERFORM pg_catalog.set_config('lock_timeout', v_was, true);
            RETURN v_ids;
        EXCEPTION WHEN lock_not_available THEN
            IF v_rehearsed OR v_edges OR pg_catalog.clock_timestamp() >= v_until THEN
                RAISE EXCEPTION 'AGM12: other writes are using the author records of these '
                                'claims; nothing was changed, retry'
                    USING ERRCODE = '40001';
            END IF;
        END;
    END LOOP;
END $$;

-- After the claims are back: each record in a subtransaction of its own, so what
-- 475's guard refuses stays as it was. The order is for a stable report only.
CREATE FUNCTION public.epigraph_narrow_act_authors(
    p_claims uuid[], p_from uuid[], p_to_groups uuid[], p_to text, p_reason text,
    p_locked uuid[])
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
-- The edges follow one statement each, and the triggers of `edges` compile theirs
-- anew each time (4 ms of 5) where compiling is on.
SET jit = off AS $$
DECLARE
    r record;
    v_wide uuid;
    v_key bytea;
    v_why text;
    v_out jsonb := '[]'::jsonb;
BEGIN
    FOR r IN
        WITH c AS MATERIALIZED (
            SELECT * FROM public.epigraph_author_take_back_candidates(
                p_claims, p_from, p_to_groups, p_to)
        ), opened AS (
            SELECT o.agent_id, array_agg(o.edge_id) AS edges
              FROM public.epigraph_author_opened_affiliations(
                       ARRAY(SELECT c.agent_id FROM c WHERE c.stays IS NULL ORDER BY c.agent_id),
                       ARRAY(SELECT c.to_group FROM c WHERE c.stays IS NULL ORDER BY c.agent_id)) o
             GROUP BY o.agent_id
        )
        SELECT c.*, COALESCE(opened.edges, ARRAY[]::uuid[]) AS opened
          FROM c LEFT JOIN opened ON opened.agent_id = c.agent_id
         ORDER BY c.organisation, c.agent_id
    LOOP
        IF r.stays IS NOT NULL THEN
            v_out := v_out || jsonb_build_array(jsonb_build_object(
                'agent_id', r.agent_id, 'why', r.stays, 'outcome', 'kept'));
            CONTINUE;
        END IF;
        IF r.agent_id <> ALL (p_locked) THEN
            RAISE EXCEPTION 'AGM12: an author record changed while the act ran; nothing was '
                            'changed, retry'
                USING ERRCODE = '40001';
        END IF;
        SELECT a.scope_group_id INTO v_wide FROM public.agents a WHERE a.id = r.agent_id;
        v_why := NULL;
        IF EXISTS (SELECT 1 FROM public.epigraph_agent_absorbed(r.agent_id) b
                     JOIN public.agent_merges m ON m.merged_into = b.agent_id
                    WHERE m.reverted_at IS NULL AND m.from_group_id IS DISTINCT FROM r.to_group)
           OR (r.organisation AND public.epigraph_affiliation_still_credited(
                                      r.opened, v_wide, r.to_group))
        THEN
            v_why := 'still_named';
        ELSE
            v_key := COALESCE(r.scoped_key, sha256(convert_to(
                'epigraph:taken-back-author:' || r.agent_id::text, 'UTF8')));
            IF EXISTS (SELECT 1 FROM public.agents x
                        WHERE x.scope_group_id = r.to_group AND x.scoped_name_key = v_key
                          AND x.id <> r.agent_id) THEN
                v_key := sha256(convert_to(
                    'epigraph:taken-back-author:' || r.agent_id::text, 'UTF8'));
            END IF;
            BEGIN
                IF v_wide IS NULL THEN
                    UPDATE public.edges e
                       SET visibility = 'group', owner_group_id = r.to_group,
                           co_owner_group_id = NULL
                     WHERE e.id = ANY (r.opened) AND e.visibility = 'public';
                    -- 475's guard counts what still names it.
                    UPDATE public.agents a
                       SET scope_group_id = r.to_group, scoped_name_key = v_key
                     WHERE a.id = r.agent_id;
                ELSE
                    PERFORM pg_catalog.set_config(
                        'epigraph.author_widening_act',
                        pg_catalog.pg_current_xact_id()::text || ':' || r.agent_id::text, true);
                    UPDATE public.agents a
                       SET scope_group_id = r.to_group, scoped_name_key = v_key
                     WHERE a.id = r.agent_id;
                    PERFORM pg_catalog.set_config('epigraph.author_widening_act', '', true);
                    -- The guard lets a declared move between groups pass uncounted. An
                    -- affiliation the share opened counts for one until its other
                    -- end follows.
                    IF public.epigraph_agent_foreign_references(r.agent_id, r.to_group)
                       > (SELECT count(*) FROM public.edges e
                           WHERE e.id = ANY (r.opened)
                             AND (e.co_owner_group_id IS NOT NULL
                                  OR e.owner_group_id <> r.to_group)) THEN
                        RAISE EXCEPTION 'AGN02: still named outside the group'
                            USING ERRCODE = '42501';
                    END IF;
                END IF;
            EXCEPTION
                WHEN insufficient_privilege THEN
                    v_why := CASE WHEN SQLERRM LIKE 'AGN01%' THEN 'principal'
                                  WHEN SQLERRM LIKE 'AGN02%' THEN 'still_named' END;
                    IF v_why IS NULL THEN RAISE; END IF;
                WHEN unique_violation THEN
                    RAISE EXCEPTION 'AGM12: an author record changed while the act ran; nothing '
                                    'was changed, retry'
                        USING ERRCODE = '40001', DETAIL = SQLERRM;
            END;
        END IF;
        v_out := v_out || jsonb_build_array(jsonb_strip_nulls(jsonb_build_object(
            'agent_id', r.agent_id, 'why', v_why,
            'outcome', CASE WHEN v_why IS NULL THEN 'hidden' ELSE 'kept' END)));
    END LOOP;
    IF v_out = '[]'::jsonb THEN
        RETURN;
    END IF;
    PERFORM pg_catalog.set_config('epigraph.author_narrowing_report', v_out::text, true);
    INSERT INTO public.security_events (event_type, agent_id, success, details)
    VALUES ('author.narrowed', public.epigraph_principal_id(), true,
            jsonb_build_object('claim_ids', to_jsonb(p_claims), 'to', p_to,
                               'reason', p_reason, 'authors', v_out,
                               'migration', 516, 'session_user', session_user::text)
            || CASE WHEN public.epigraph_narrowing_rehearsed()
                    THEN '{"rehearsal": true}'::jsonb ELSE '{}'::jsonb END);
END $$;

-- ===================================================================
-- D. THE NARROWING: 455's body; deltas: the three `516:` statements
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_narrow_claims(
    p_claim_ids uuid[], p_to text, p_reason text)
RETURNS TABLE (claim_id uuid, outcome text, readers_losing bigint, admitted_by text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE
    v_principal uuid := public.epigraph_principal_id();
    v_readable uuid[] := COALESCE(public.epigraph_session_groups(), ARRAY[]::uuid[]);
    v_human uuid;
    v_person boolean;
    v_registered boolean;
    v_home uuid;
    v_own_personal uuid;
    v_window interval;
    v_trusted_from timestamptz;
    v_ids uuid[];
    v_cls_ids uuid[];
    v_cls_out text[];
    v_cls_own uuid[];
    v_cls_tgt uuid[];
    v_cls_rl bigint[];
    v_cls_by text[];
    v_cls_ev uuid[];
    v_bad boolean;
    v_todo uuid[];
    v_moved bigint := 0;
    v_evidence uuid[];
    v_at_meet uuid[];
    v_ev_edges bigint := 0;
    v_decl_held bigint := 0;
    v_authors uuid[];
BEGIN
    PERFORM pg_catalog.set_config('epigraph.author_narrowing_report', '', true);  -- 516
    IF v_principal IS NULL THEN
        RAISE EXCEPTION 'VIS01: narrowing needs an authenticated principal; nothing was changed'
            USING ERRCODE = '42501';
    END IF;
    IF p_to IS NULL OR p_to NOT IN ('group', 'private') THEN
        RAISE EXCEPTION 'VIS03: narrow_claims takes to = ''group'' (leave public) or '
                        '''private'' (leave a team); nothing was changed' USING ERRCODE = '22023';
    END IF;
    IF p_reason IS NULL OR length(btrim(p_reason)) = 0 THEN
        RAISE EXCEPTION 'VIS03: narrow_claims needs a non-empty reason; nothing was changed'
            USING ERRCODE = '22023';
    END IF;
    SELECT array_agg(DISTINCT x) INTO v_ids FROM unnest(p_claim_ids) x WHERE x IS NOT NULL;
    IF v_ids IS NULL OR cardinality(v_ids) > 500 THEN
        RAISE EXCEPTION 'VIS03: narrow_claims takes 1 to 500 claim ids; nothing was changed'
            USING ERRCODE = '22023';
    END IF;

    -- A person, not an operated agent (section 2, WHO).
    v_human := public.epigraph_human_of(v_principal, false);
    v_person := public.epigraph_is_human_principal(v_principal)
                AND (v_human IS NULL OR v_human = v_principal);
    -- 455 section 6: who may take back a share or a publicize.
    v_registered := public.epigraph_is_human_operator(v_principal);

    -- The caller's home group, as share computes it.
    SELECT a.operator_group_id INTO v_home FROM public.epigraph_operator_actor(v_principal) a;
    IF v_home IS NULL THEN
        SELECT g.id INTO v_home FROM public.groups g
         WHERE g.did_key = 'did:epigraph:personal:' || v_principal::text
           AND g.kind = 'personal';
    END IF;

    -- 455 section 3: a claim in the caller's OWN personal group is already
    -- private, whatever group an operator link they carry calls home.
    SELECT g.id INTO v_own_personal FROM public.groups g
     WHERE g.did_key = 'did:epigraph:personal:' || v_principal::text AND g.kind = 'personal';

    -- The window, read live; no row is no window.
    SELECT s.undo_window, s.audit_trusted_from INTO v_window, v_trusted_from
      FROM public.share_settings s WHERE s.singleton;
    v_window := COALESCE(v_window, interval '0');
    -- Only rows written since 396 vetted who may write them, and none from
    -- the future (section 2, THE UNDO WINDOW).
    v_trusted_from := GREATEST(pg_catalog.now() - v_window,
                               COALESCE(v_trusted_from, 'infinity'::timestamptz));

    -- Lock what may be acted on before classifying it (206's header).
    PERFORM 1 FROM public.claims c
      WHERE c.id = ANY(v_ids)
        AND (c.visibility::text = 'public' OR c.owner_group_id = ANY(v_readable))
      ORDER BY c.id FOR NO KEY UPDATE;

    WITH c0 AS (
        SELECT i.id,
               c.visibility::text AS vis,
               c.owner_group_id AS own,
               c.agent_id AS author,
               CASE WHEN p_to = 'group' THEN c.owner_group_id ELSE v_home END AS tgt,
               (c.id IS NOT NULL
                AND (c.visibility::text = 'public' OR c.owner_group_id = ANY(v_readable)))
                 AS readable
          FROM unnest(v_ids) AS i(id)
          LEFT JOIN public.claims c ON c.id = i.id
    ), shares AS MATERIALIZED (
        -- 455 section 6: every share that named one of these claims.
        SELECT s.details -> 'claim_ids' AS ids, s.details ->> 'to_group_id' AS tg
          FROM public.security_events s
         WHERE p_to = 'private'
           AND s.event_type = 'claim.shared_with_team'
           AND s.success
           AND (s.details -> 'claim_ids') ?| v_ids::text[]
    ), act AS (
        -- The caller's latest act in the window that this narrowing reverses.
        SELECT c0.*, w.id AS ev, w.created_at AS ev_at,
               (c0.author IS NOT DISTINCT FROM v_principal
                OR public.epigraph_human_of(c0.author, false) IS NOT DISTINCT FROM v_principal)
                 AS mine,
               (p_to = 'group' OR EXISTS (
                    SELECT 1 FROM shares s
                     WHERE s.tg = c0.own::text
                       AND s.ids @> pg_catalog.jsonb_build_array(c0.id))) AS undo
          FROM c0
          LEFT JOIN LATERAL (
               SELECT e.id, e.created_at FROM public.security_events e
                WHERE c0.readable AND v_person
                  AND e.agent_id = v_principal
                  AND e.success
                  AND e.created_at >= v_trusted_from
                  AND e.created_at <= pg_catalog.now()
                  AND (e.details -> 'claim_ids') @> pg_catalog.jsonb_build_array(c0.id)
                  AND CASE WHEN p_to = 'group' THEN
                             e.event_type = 'claim.publicized'
                             AND (e.details -> 'owner_group_ids')
                                 @> pg_catalog.jsonb_build_array(c0.own)
                           ELSE
                             e.event_type = 'claim.shared_with_team'
                             AND (e.details ->> 'to_group_id') = c0.own::text
                             AND (e.details ->> 'from_group_id') = v_home::text
                      END
                ORDER BY e.created_at DESC, e.id
                LIMIT 1) w ON true
    ), c1 AS (
        SELECT c0.id, c0.vis, c0.own, c0.tgt, c0.mine, c0.undo, c0.ev, c0.ev_at,
               CASE
                 WHEN NOT c0.readable THEN 'not_found'
                 WHEN NOT v_person THEN 'refused_not_person'
                 -- 455 section 5: someone else's claim, only by undoing the
                 -- caller's own act, while no later act of that kind (or its
                 -- undo) has replaced it.
                 WHEN NOT c0.mine
                      AND (c0.ev IS NULL OR EXISTS (
                           SELECT 1 FROM public.security_events l
                            WHERE l.id <> c0.ev
                              AND l.success
                              AND l.created_at >= c0.ev_at
                              AND l.event_type IN ('claim.publicized', 'claim.shared_with_team',
                                                   'claim.narrowed')
                              AND (l.details -> 'claim_ids')
                                  @> pg_catalog.jsonb_build_array(c0.id)
                              AND CASE l.event_type
                                    WHEN 'claim.narrowed' THEN (l.details ->> 'to') = p_to
                                    WHEN 'claim.publicized' THEN p_to = 'group'
                                    ELSE p_to = 'private' END))
                   THEN 'refused_not_own'
                 WHEN p_to = 'private' AND v_home IS NULL THEN 'refused_no_home'
                 WHEN p_to = 'group' AND c0.vis <> 'public' THEN 'refused_not_narrowable'
                 WHEN p_to = 'private' AND (c0.vis <> 'group' OR c0.own = v_home
                                            OR c0.own = v_own_personal)
                   THEN 'refused_not_narrowable'
                 WHEN p_to = 'group' AND NOT EXISTS (
                        SELECT 1 FROM public.epigraph_live_memberships(v_principal) m
                         WHERE m.group_id = c0.own)
                   THEN 'refused_not_member'
                 -- 455 section 2: what is sealed for the group stays with it.
                 -- (A proposal's state holds no narrowing.)
                 WHEN public.epigraph_visibility_act_block(c0.id, false) LIKE 'refused_sealed%'
                   THEN public.epigraph_visibility_act_block(c0.id, false)
                 ELSE 'candidate'
               END AS o
          FROM act c0
    ), rl AS MATERIALIZED (
        -- Once per distinct (from, to), not once per claim.
        SELECT k.fp, k.own, k.tgt,
               public.epigraph_narrowing_readers_losing(k.fp, k.own, k.tgt) AS n
          FROM (SELECT DISTINCT c1.vis = 'public' AS fp, c1.own, c1.tgt
                  FROM c1 WHERE c1.o = 'candidate') k
    ), c2 AS (
        SELECT c1.*,
               r.n AS rl,
               -- Admitted without the window: the caller's own claim only.
               (r.n = 0 AND c1.mine) AS free
          FROM c1
          LEFT JOIN rl r
            ON c1.o = 'candidate' AND r.fp = (c1.vis = 'public')
           AND r.own = c1.own AND r.tgt = c1.tgt
    ), c3 AS (
        SELECT c2.*,
               CASE
                 WHEN c2.o <> 'candidate' THEN c2.o
                 WHEN NOT c2.free AND c2.ev IS NULL THEN 'refused_readers_losing'
                 WHEN NOT c2.free
                      AND public.epigraph_narrowing_built_on(c2.id, c2.tgt, c2.ev_at)
                   THEN 'refused_built_on'
                 -- 455 section 6.
                 WHEN c2.undo AND v_registered IS NOT TRUE THEN 'refused_undo_not_human'
                 ELSE 'narrow'
               END AS fo,
               CASE
                 WHEN c2.o <> 'candidate' THEN NULL
                 WHEN c2.free AND c2.undo THEN 'undo_no_reader_loses'
                 WHEN c2.free THEN 'no_reader_loses'
                 WHEN c2.ev IS NULL THEN NULL
                 ELSE 'undo_window'
               END AS adm
          FROM c2
    )
    SELECT array_agg(c3.id ORDER BY c3.id),
           array_agg(c3.fo ORDER BY c3.id),
           array_agg(c3.own ORDER BY c3.id),
           array_agg(c3.tgt ORDER BY c3.id),
           array_agg(c3.rl ORDER BY c3.id),
           array_agg(CASE WHEN c3.fo = 'narrow' THEN c3.adm END ORDER BY c3.id),
           array_agg(CASE WHEN c3.fo = 'narrow' AND c3.adm = 'undo_window' THEN c3.ev END
                     ORDER BY c3.id)
      INTO v_cls_ids, v_cls_out, v_cls_own, v_cls_tgt, v_cls_rl, v_cls_by, v_cls_ev
      FROM c3;

    SELECT COALESCE(bool_or(u.o <> 'narrow'), false),
           array_agg(u.id ORDER BY u.id) FILTER (WHERE u.o = 'narrow')
      INTO v_bad, v_todo
      FROM unnest(v_cls_ids, v_cls_out) AS u(id, o);
    IF v_bad OR v_todo IS NULL THEN
        RETURN QUERY
            SELECT u.id, u.o, u.rl, u.b
              FROM unnest(v_cls_ids, v_cls_out, v_cls_rl, v_cls_by) AS u(id, o, rl, b)
             ORDER BY u.id;
        RETURN;
    END IF;

    -- 516: the authors that may be hidden with the claims, locked before the first
    -- edge is written.
    v_authors := public.epigraph_narrow_act_authors_lock(v_cls_ids, v_cls_own, v_cls_tgt, p_to);

    -- The narrowed claims' evidence, and the edges on it that sit on their
    -- endpoint meet or are DECLARED, read before anything moves (section 2,
    -- WHAT MOVES).
    SELECT COALESCE(array_agg(ev.id ORDER BY ev.id), ARRAY[]::uuid[]) INTO v_evidence
      FROM public.evidence ev WHERE ev.claim_id = ANY(v_todo);
    SELECT COALESCE(array_agg(m.id), ARRAY[]::uuid[]) INTO v_at_meet
      FROM (
        SELECT e.id, e.visibility, e.owner_group_id, e.co_owner_group_id,
               e.declared_owner_group_id AS dg,
               COALESCE(s.v, 'public')::text AS sv,
               COALESCE(s.g, '00000000-0000-0000-0000-000000000000'::uuid) AS sg,
               COALESCE(t.v, 'public')::text AS tv,
               COALESCE(t.g, '00000000-0000-0000-0000-000000000000'::uuid) AS tg,
               CASE WHEN public.epigraph_edge_writer_scope(e.source_type, e.target_type)
                         AND EXISTS (SELECT 1 FROM public.groups wg WHERE wg.id = e.writer_group_id)
                    THEN e.writer_group_id END AS wg
          FROM public.edges e
          CROSS JOIN LATERAL public.epigraph_node_tenancy(e.source_id, e.source_type) s
          CROSS JOIN LATERAL public.epigraph_node_tenancy(e.target_id, e.target_type) t
         WHERE (e.source_type = 'evidence' AND e.source_id = ANY(v_evidence))
            OR (e.target_type = 'evidence' AND e.target_id = ANY(v_evidence))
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

    PERFORM pg_catalog.set_config('search_path', 'public, pg_temp', true);  -- see 206's header
    -- THE narrowing statement. The propagation trigger narrows every derived
    -- row with it.
    IF p_to = 'group' THEN
        UPDATE public.claims c
           SET visibility = 'group', updated_at = now()
          FROM unnest(v_cls_ids, v_cls_out, v_cls_own) AS u(id, o, g)
         WHERE c.id = u.id AND u.o = 'narrow'
           AND c.visibility::text = 'public' AND c.owner_group_id = u.g;
    ELSE
        UPDATE public.claims c
           SET owner_group_id = v_home, updated_at = now()
          FROM unnest(v_cls_ids, v_cls_out, v_cls_own) AS u(id, o, g)
         WHERE c.id = u.id AND u.o = 'narrow'
           AND c.visibility::text = 'group' AND c.owner_group_id = u.g;
    END IF;
    GET DIAGNOSTICS v_moved = ROW_COUNT;
    IF v_moved <> cardinality(v_todo) THEN
        RAISE EXCEPTION 'VIS04: % of % claim(s) changed owner or visibility while narrow_claims '
                        'ran; nothing was changed, retry', cardinality(v_todo) - v_moved,
                        cardinality(v_todo) USING ERRCODE = '40001';
    END IF;

    -- The edges on the narrowed claims' evidence, re-met for the narrower
    -- tenancy: never widened (section 2, WHAT MOVES).
    IF cardinality(v_evidence) > 0 THEN
        WITH ep AS (
          SELECT e.id, e.visibility::text AS ev, e.owner_group_id AS eg,
                 e.co_owner_group_id AS eco,
                 e.declared_owner_group_id AS dg, e.declared_co_owner_group_id AS dco,
                 COALESCE(s.v, 'public')::text AS sv,
                 COALESCE(s.g, '00000000-0000-0000-0000-000000000000'::uuid) AS sg,
                 COALESCE(t.v, 'public')::text AS tv,
                 COALESCE(t.g, '00000000-0000-0000-0000-000000000000'::uuid) AS tg
            FROM public.edges e
            CROSS JOIN LATERAL public.epigraph_node_tenancy(e.source_id, e.source_type) s
            CROSS JOIN LATERAL public.epigraph_node_tenancy(e.target_id, e.target_type) t
           WHERE (e.source_type = 'evidence' AND e.source_id = ANY(v_evidence))
              OR (e.target_type = 'evidence' AND e.target_id = ANY(v_evidence))
           ORDER BY e.id
        ), meet AS (
          SELECT ep.id, ep.ev, ep.eg, ep.eco, ep.dg, ep.dco,
                 'group'::varchar(16) AS v,
                 CASE WHEN ep.sv = 'public' THEN ep.tg ELSE ep.sg END AS g,
                 CASE WHEN ep.sv = 'group' AND ep.tv = 'group' AND ep.sg <> ep.tg
                           THEN ep.tg ELSE NULL END AS co
            FROM ep
           WHERE NOT (ep.sv = 'public' AND ep.tv = 'public')
        ), decided AS (
          -- On its meet before (derived) or declared: the rule with its
          -- declaration. Off its meet and not declared: the rule with its
          -- CURRENT group tuple standing in for a declaration, so it is
          -- intersected with the meet, never widened to it.
          SELECT m.id, m.dg, d.v, d.g, d.co, d.unmet
            FROM meet m
            CROSS JOIN LATERAL public.epigraph_edge_declared_meet(
                 CASE WHEN m.id = ANY(v_at_meet) THEN m.dg
                      WHEN m.ev = 'group' THEN m.eg END,
                 CASE WHEN m.id = ANY(v_at_meet) THEN m.dco
                      WHEN m.ev = 'group' THEN m.eco END,
                 m.v, m.g, m.co) d
        ), upd AS (
          UPDATE public.edges e
             SET visibility = m.v, owner_group_id = m.g, co_owner_group_id = m.co
            FROM decided m
           WHERE m.id = e.id
             AND m.v = 'group'
             AND m.g IS NOT NULL
             AND (e.visibility, e.owner_group_id, e.co_owner_group_id)
                 IS DISTINCT FROM (m.v, m.g, m.co)
          RETURNING e.id
        )
        SELECT (SELECT count(*) FROM upd),
               (SELECT count(*) FROM decided h WHERE h.dg IS NOT NULL AND h.unmet)
          INTO v_ev_edges, v_decl_held;
    END IF;

    INSERT INTO public.security_events (event_type, agent_id, success, details)
    SELECT 'claim.narrowed', v_principal, true,
           jsonb_build_object(
             'claim_ids', to_jsonb(v_todo),
             'to', p_to,
             'from_group_ids', to_jsonb(ARRAY(SELECT DISTINCT u.g
                                               FROM unnest(v_cls_own) AS u(g) ORDER BY 1)),
             'to_group_ids', to_jsonb(ARRAY(SELECT DISTINCT u.g
                                             FROM unnest(v_cls_tgt) AS u(g) ORDER BY 1)),
             'readers_losing', (SELECT COALESCE(sum(u.rl), 0)
                                  FROM unnest(v_cls_rl) AS u(rl)),
             'admitted_no_reader_loses', (SELECT count(*) FROM unnest(v_cls_by) AS u(b)
                                           WHERE u.b IN ('no_reader_loses',
                                                         'undo_no_reader_loses')),
             'admitted_undo_window', (SELECT count(*) FROM unnest(v_cls_by) AS u(b)
                                       WHERE u.b = 'undo_window'),
             'undo_event_ids', to_jsonb(ARRAY(SELECT DISTINCT u.e FROM unnest(v_cls_ev) AS u(e)
                                               WHERE u.e IS NOT NULL ORDER BY 1)),
             'reason', p_reason,
             'evidence_edges_narrowed', v_ev_edges,
             'declared_evidence_edges_held', v_decl_held,
             'migration', 396,
             'session_user', session_user::text);
    PERFORM pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true);
    -- 516: the author records the caller's group had opened follow the claims back.
    PERFORM public.epigraph_narrow_act_authors(
        v_cls_ids, v_cls_own, v_cls_tgt, p_to, p_reason, v_authors);

    RETURN QUERY
        SELECT u.id, 'narrowed'::text, u.rl, u.b
          FROM unnest(v_cls_ids, v_cls_rl, v_cls_by) AS u(id, rl, b)
         ORDER BY u.id;
END $$;

-- ===================================================================
-- E. OWNERSHIP AND GRANTS
-- ===================================================================
DO $$
DECLARE
    f text;
    v_maint boolean := EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                                WHERE rolname = 'epigraph_maintenance');
    v_app boolean := EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app');
BEGIN
    FOREACH f IN ARRAY ARRAY[
        'epigraph_agent_scope_left()',
        'epigraph_author_take_back_candidates(uuid[], uuid[], uuid[], text)',
        'epigraph_author_opened_affiliations(uuid[], uuid[])',
        'epigraph_affiliation_still_credited(uuid[], uuid, uuid)',
        'epigraph_narrowing_rehearsed()',
        'epigraph_narrowing_rehearsal_ends()',
        'epigraph_narrow_act_authors_lock(uuid[], uuid[], uuid[], text)',
        'epigraph_narrow_act_authors(uuid[], uuid[], uuid[], text, text, uuid[])'] LOOP
        IF v_maint THEN
            EXECUTE 'ALTER FUNCTION public.' || f || ' OWNER TO epigraph_maintenance';
        END IF;
        EXECUTE 'REVOKE EXECUTE ON FUNCTION public.' || f || ' FROM PUBLIC';
        IF v_app THEN
            EXECUTE 'REVOKE EXECUTE ON FUNCTION public.' || f || ' FROM epigraph_app';
        END IF;
    END LOOP;
    IF NOT v_maint THEN
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 516 functions stay '
                     'owned by the migration runner.';
    END IF;
END $$;
