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
-- needs a person, so a maintenance session is not one.
--
-- WHICH RECORDS. A public author record that a document ingest recorded, by
-- name or by ORCID, on a PUBLIC authorship (`ingest_written.author_name` /
-- `.author_orcid`). That record, not the stored name, is how the ingest finds
-- the author again and what lets 371 link it to a person, so both answer after
-- the correction as before it. A group's own record, and one with no public
-- record, is answered like an unknown id: the caller is told nothing of it.
-- A principal, an organization, a record carrying two ORCIDs
-- (`epigraph_author_hold`, 476) and a record merged into another one are
-- refused.
--
-- WHAT STAYS. The key, the ORCID, every edge with the spelling its document
-- gave, and the ingest's record. A later document that uses the CORRECTED name
-- and no ORCID is matched on the record, which holds the original name: it may
-- get a record of its own, which an author merge or a link joins.
--
-- REFUSALS, each changing nothing, in 371's codes:
--   AIL01 (42501) the caller is not a live instance admin (elevated while armed);
--   AIL02 (22023) a missing argument, a blank reason, a name that is blank,
--         longer than the column, holds a control or invisible formatting
--         character, starts with `org:` or is the one stored, or an id that is
--         no public author record;
--   AIL03 (22023) a record that is not a person's, or that was merged.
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
    v_new       text := pg_catalog.regexp_replace(p_name, '^\s+|\s+$', '', 'g');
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

    IF p_agent IS NULL OR p_name IS NULL OR p_reason IS NULL OR p_reason ~ '^\s*$' THEN
        RAISE EXCEPTION 'AIL02: the author record, the corrected name and a reason are required; '
                        'nothing was changed'
            USING ERRCODE = '22023';
    END IF;
    -- C0, DEL and C1 controls; zero-width space and the direction marks,
    -- embeddings and isolates; the byte order mark. The zero-width joiners stay:
    -- some scripts write names with them.
    IF v_new = '' OR pg_catalog.length(v_new) > 255 OR v_new ~* '^org:'
       OR v_new ~ '[\u0001-\u001f\u007f-\u009f\u200b\u200e\u200f\u2028-\u202e\u2060-\u2069\ufeff]'
    THEN
        RAISE EXCEPTION 'AIL02: a name has 1 to 255 characters, none of them a control or '
                        'invisible formatting character, and does not start with ''org:''; '
                        'nothing was changed'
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
    v_why := CASE
        WHEN EXISTS (SELECT 1 FROM public.agent_merges m
                      WHERE m.merged_agent_id = p_agent AND m.reverted_at IS NULL)
            THEN 'was merged into another author record, whose name is the one shown'
        ELSE CASE public.epigraph_author_hold(p_agent, NULL)
            WHEN 'principal' THEN 'is or was a principal here, not only an author of documents'
            WHEN 'organisation' THEN 'is an organization'
            WHEN 'conflicting_orcid' THEN 'carries more than one ORCID'
        END
    END;
    IF v_why IS NOT NULL THEN
        RAISE EXCEPTION 'AIL03: % %; nothing was changed', p_agent, v_why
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
