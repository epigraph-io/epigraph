-- Migration 556: an instance admin corrects the name of an ingested author.
--
-- EVIDENCE
-- Backlog wave M1222, item E-14. The document ingest stores an author under
-- the name a document gives it. When that name is wrong (a misspelling, a lost
-- accent), nothing corrects it: `agents_self_update` (077) lets an agent change
-- its own row only, and an author record is nobody's login.
--
-- CHANGE: one function.
--   epigraph_correct_author_name(p_agent uuid, p_name text, p_reason text)
--     RETURNS TABLE (agent_id uuid, old_name text, new_name text)
-- It sets `agents.display_name` of one author record and writes one
-- `platform.custodial_act` row, act `agent.name_correct`, with both names and
-- the reason. No policy, grant on a table, or existing function changes.
--
-- WHO. As 371's link of an author record to a person: a live instance admin
-- (`role:platform-custodian`), elevated while admin scopes are armed. The act
-- needs a person, so a maintenance session is not one. An elevated session of
-- the servers writes nothing, so while admin scopes are armed neither the route
-- nor the tool corrects a name, as neither links one through 371.
--
-- WHICH RECORDS. A public author record that a document ingest recorded, by
-- name or by ORCID, on a PUBLIC authorship (`ingest_written.author_name` /
-- `.author_orcid`). That record, not the stored name, is how the ingest finds
-- the author again and what lets 371 link it to a person, so both answer after
-- the correction as before it. A group's own record, and one with no public
-- record, is answered like an unknown id: the caller is told nothing of it.
-- A principal, an organization, a record carrying two ORCIDs
-- (`epigraph_author_hold`, 476) and a record merged into another one are
-- refused. What holds a record is judged on every record, also one the caller
-- does not read; the refusal then reads the same as for a principal. It names an
-- organization, and two ORCIDs only where the caller reads both. Every record
-- whose `key_kind` is not `seed-derived` counts as a principal (494).
--
-- WHICH NAMES. 1 to 255 characters with something to see, after the spaces
-- around it are taken off. No control, bidi or other invisible character, as
-- `agent.rs::is_format_char` lists them for a name of an identity provider, and
-- no filler or blank. An invisible character that a script needs stays where it
-- needs it, and only there:
--   * U+200C and U+200D between two letters or signs of an Arabic-family, Indic,
--     South-East Asian or Mongolian script; also at a word's end one U+200D
--     after a Malayalam virama (the older spelling of a chillu letter) or after
--     Bengali ta and virama (the older khanda ta), and one U+200C after heh
--     (Kurdish);
--   * a variation selector after a Han ideograph, a Mongolian one after a
--     Mongolian letter, and U+180E between two Mongolian letters.
-- Three whole blocks no name is written with are refused, since each holds a
-- blank: U+13430 (Egyptian controls), U+16FE0 (ideographic symbols) and U+1D100
-- (music). Other rare blanks are not looked for one by one.
-- A name that starts with `org:`, in full-width letters too, is refused: that is
-- how an organization's record is named.
-- The reason has 1 to 2000 characters, none of them a control or bidi character
-- but newline and tab.
--
-- WHAT STAYS. The key, the ORCID, every edge with the spelling its document
-- gave, and the ingest's record. A document that uses the CORRECTED name
-- and no ORCID is matched on the record, which holds the original name: it may
-- get a record of its own, which an author merge or a link joins. The same
-- document ingested again with the corrected name is such a document: it then
-- lists both records.
--
-- REFUSALS, each changing nothing, in 371's codes:
--   AIL01 (42501) the caller is not a live instance admin (elevated while armed);
--   AIL02 (22023) a missing argument, a name or reason not as above, the name
--         that is stored already, or an id that is no public author record;
--   AIL03 (22023) a record that is not one person's, or that was merged.
--
-- CONCURRENCY. The row is locked as 517's merge locks it, so a correction and
-- a merge run one after the other. An ingest needs no lock against this: it
-- matches on the record, and the id it credits does not change.
--
-- ROLLOUT. One new function; `lock_timeout` 3 s; rerunnable. Before the
-- binaries of this change (their route and tool call it), after 476.
-- UNDO: `docs/runbooks/556-undo.sql`. Corrected names stay.

SET LOCAL lock_timeout = '3s';

CREATE OR REPLACE FUNCTION public.epigraph_correct_author_name(
    p_agent uuid, p_name text, p_reason text)
RETURNS TABLE (agent_id uuid, old_name text, new_name text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE
    v_principal uuid := public.epigraph_principal_id();
    v_admin     public.role_assignments%ROWTYPE;
    v_old       text;
    -- Spaces, the ones `\s` does not know in every locale too.
    c_space     CONSTANT text := '\s\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000';
    -- What shows nothing and is no space. Three ranges are whole
    -- blocks that no name is written with, and that hold a blank: U+13430
    -- (Egyptian controls), U+16FE0 (ideographic symbols), U+1D100 (music).
    c_unseen    CONSTANT text := '\u0001-\u0008\u000e-\u001f\u007f-\u0084\u0086-\u009f\u00ad'
        '\u034f\u0600-\u0605\u061c\u06dd\u070f\u0890\u0891\u08e2\u115f\u1160\u17b4\u17b5'
        '\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f\u2800\u3164\ufe00-\ufe0f'
        '\ufeff\uffa0\ufff0-\ufffc\U000110bd\U000110cd\U00013430-\U0001345f'
        '\U00016fe0-\U00016fff\U0001bca0-\U0001bca3\U0001d100-\U0001d1ff\U000e0000-\U000e0fff';
    -- Marks that sit on another character.
    c_marks     CONSTANT text := '\u0300-\u036f\u1ab0-\u1aff\u1dc0-\u1dff\u20d0-\u20ff\ufe20-\ufe2f';
    -- The scripts whose letters are joined or kept apart by U+200D and U+200C.
    c_joining   CONSTANT text := '\u0606-\u061b\u061d-\u06dc\u06de-\u070e\u0710-\u088f'
        '\u0892-\u08e1\u08e3-\u109f\u1780-\u17b3\u17b6-\u17ff\u1810-\u18af\ufb50-\ufdff\ufe70-\ufefc';
    v_new       text;
    v_plain     text;
    v_why       text;
BEGIN
    IF v_principal IS NOT NULL
       AND COALESCE(public.epigraph_is_instance_admin(v_principal), false)
       AND (NOT COALESCE(public.epigraph_admin_scopes_armed(), false)
            OR COALESCE(public.epigraph_is_elevated(), false)) THEN
        SELECT * INTO v_admin
          FROM public.role_assignments ra
         WHERE ra.role = 'role:platform-custodian'
           AND ra.holder_person_id = v_principal
           AND ra.revoked_at IS NULL
           AND ra.valid_from <= pg_catalog.clock_timestamp()
           AND (ra.valid_to IS NULL OR pg_catalog.clock_timestamp() < ra.valid_to)
         ORDER BY ra.valid_from DESC, ra.id
         LIMIT 1;
    END IF;
    IF v_admin.id IS NULL THEN
        RAISE EXCEPTION 'AIL01: correcting an author''s name is an instance admin''s act (a live '
                        'role:platform-custodian, elevated while admin scopes are armed); nothing '
                        'was changed'
            USING ERRCODE = '42501';
    END IF;

    IF p_agent IS NULL OR p_name IS NULL OR p_reason IS NULL THEN
        RAISE EXCEPTION 'AIL02: the author record, the corrected name and a reason are required; '
                        'nothing was changed'
            USING ERRCODE = '22023';
    END IF;
    IF pg_catalog.length(p_reason) > 2000
       OR p_reason ~ '[\u0001-\u0008\u000b-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]'
       OR pg_catalog.regexp_replace(p_reason, '[' || c_space || c_unseen || ']+', '', 'g') = ''
    THEN
        RAISE EXCEPTION 'AIL02: a reason has 1 to 2000 characters, and no control or text-direction '
                        'character but newline and tab; nothing was changed'
            USING ERRCODE = '22023';
    END IF;

    v_new := pg_catalog.regexp_replace(
        p_name, '^[' || c_space || ']+|[' || c_space || ']+$', '', 'g');
    -- The name without the invisible characters its script needs.
    -- One joiner after a Malayalam virama or an old Bengali khanda ta, and one
    -- after a Kurdish heh that ends a word.
    v_plain := pg_catalog.regexp_replace(
        v_new, '(\u0d4d|\u09a4\u09cd)\u200d(?![\u200c\u200d])', '\1', 'g');
    v_plain := pg_catalog.regexp_replace(
        v_plain, '(\u0647)\u200c(?=$|[' || c_space || '!-/:-@])', '\1', 'g');
    v_plain := pg_catalog.regexp_replace(
        v_plain, '([' || c_joining || '])[\u200c\u200d](?=[' || c_joining || '])', '\1', 'g');
    v_plain := pg_catalog.regexp_replace(
        v_plain, '([\u2e80-\u2fff\u3001-\u9fff\uf900-\ufaff\U00020000-\U0003ffff])[\ufe00-\ufe0f\U000e0100-\U000e01ef]',
        '\1', 'g');
    v_plain := pg_catalog.regexp_replace(
        v_plain, '([\u1820-\u18aa])[\u180b-\u180d\u180f]', '\1', 'g');
    v_plain := pg_catalog.regexp_replace(
        v_plain, '([\u1820-\u18aa])\u180e(?=[\u1820-\u18aa])', '\1', 'g');
    IF pg_catalog.length(v_new) > 255
       OR v_plain ~ ('[' || c_unseen || '\t\n\v\f\r\u0085\u2028\u2029]')
       OR pg_catalog.regexp_replace(v_plain, '[' || c_space || c_marks || ']+', '', 'g') = ''
       OR normalize(v_plain, NFKC) ~* '^\s*org\s*:'
    THEN
        RAISE EXCEPTION 'AIL02: a name has 1 to 255 characters with something to see, no control '
                        'or invisible character that its script does not need there, and does not '
                        'start with ''org:''; nothing was changed'
            USING ERRCODE = '22023';
    END IF;

    SELECT a.display_name INTO v_old
      FROM public.agents a
     WHERE a.id = p_agent AND a.scope_group_id IS NULL
       AND EXISTS (SELECT 1 FROM public.edges e
                    WHERE e.source_type = 'agent' AND e.source_id = a.id
                      AND e.relationship = 'authored' AND e.target_type = 'paper'
                      AND e.visibility = 'public'
                      AND (e.properties -> 'ingest_written')
                          ?| ARRAY['author_orcid', 'author_name'])
       FOR UPDATE OF a;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'AIL02: % is no public author record of a document ingest; nothing was '
                        'changed', p_agent
            USING ERRCODE = '22023';
    END IF;
    IF EXISTS (SELECT 1 FROM public.agent_merges m
                WHERE m.merged_agent_id = p_agent AND m.reverted_at IS NULL) THEN
        RAISE EXCEPTION 'AIL03: % was merged into another author record, whose name is the one '
                        'shown; nothing was changed', p_agent
            USING ERRCODE = '22023';
    END IF;
    IF public.epigraph_author_hold(p_agent, NULL) IS NOT NULL THEN
        -- Judged on every record. The reason is given only as the caller could
        -- read it: without one, a record it does not read and a principal are
        -- told apart by nothing.
        v_why := CASE public.epigraph_author_hold(p_agent, public.epigraph_session_groups())
            WHEN 'organisation' THEN ' (it is an organization)'
            WHEN 'conflicting_orcid' THEN ' (it carries more than one ORCID)'
            ELSE '' END;
        RAISE EXCEPTION 'AIL03: % cannot be corrected here: it is not known to be only one '
                        'person''s author record%; nothing was changed', p_agent, v_why
            USING ERRCODE = '22023';
    END IF;
    IF v_new IS NOT DISTINCT FROM v_old THEN
        RAISE EXCEPTION 'AIL02: % already has that name; nothing was changed', p_agent
            USING ERRCODE = '22023';
    END IF;

    UPDATE public.agents a SET display_name = v_new WHERE a.id = p_agent;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'epigraph_correct_author_name must be owned by the maintenance role'
            USING ERRCODE = '42501';
    END IF;

    INSERT INTO public.security_events (event_type, agent_id, success, details)
    VALUES ('platform.custodial_act', v_admin.holder_person_id, true,
            pg_catalog.jsonb_build_object(
                'assignment_id', v_admin.id, 'role', v_admin.role,
                'valid_from', v_admin.valid_from, 'valid_to', v_admin.valid_to,
                'actor', v_admin.holder_person_id, 'act', 'agent.name_correct',
                'target_type', 'agent', 'target', p_agent,
                'details', pg_catalog.jsonb_build_object('old_name', v_old, 'new_name', v_new,
                                                         'reason', p_reason,
                                                         'migration', 556),
                'recorded_by', session_user::text,
                'confirmation', 'none'));

    RETURN QUERY SELECT p_agent, v_old, v_new;
END $$;
COMMENT ON FUNCTION public.epigraph_correct_author_name(uuid, text, text) IS
    'Migration 556: an instance admin corrects the display name of a public author record of a '
    'document ingest; audited as platform.custodial_act agent.name_correct.';
REVOKE ALL ON FUNCTION public.epigraph_correct_author_name(uuid, text, text) FROM PUBLIC;

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        ALTER FUNCTION public.epigraph_correct_author_name(uuid, text, text)
            OWNER TO epigraph_maintenance;
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; '
                     'epigraph_correct_author_name stays owned by the migration runner.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        GRANT EXECUTE ON FUNCTION public.epigraph_correct_author_name(uuid, text, text)
            TO epigraph_app;
    END IF;
END $$;
