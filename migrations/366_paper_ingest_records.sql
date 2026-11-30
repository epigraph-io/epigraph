-- 366: a document ingest RECORDS who ran it, the human that agent was bound
-- to, the prompt snapshot it was running and the ingest workflow it followed,
-- at the moment it ran (backlog b7354adc).
--
-- ===================================================================
-- 1. WHY
--
-- `GET /api/v1/papers` names, per ingest of a paper, the ingesting agent, its
-- human and its prompt snapshot. Until now every such entry was DERIVED:
-- nothing was written at ingest, so the human and the snapshot were read back
-- from the binding record and the snapshot history at the instant of the
-- principal's oldest readable ingest-written edge on the paper
-- (`AuthoredByRepository::for_paper_ingests`). Two things cannot be derived:
--
--   * the ingest workflow the run followed: nothing else records it;
--   * the snapshot the agent was ACTUALLY running. 199 places a recurring
--     prompt state at its first or its latest start only, so a later return
--     to an earlier state can move the derived answer for a past instant
--     (ran A, then B, then A again, ingested, then B again, then A again: the
--     derived answer for the ingest becomes B). A record taken at the ingest
--     does not move.
--
-- ===================================================================
-- 2. THE CHANGE
--
-- `public.paper_ingest_records`: one row per (paper, ingesting principal),
-- the FIRST recorded ingest of that paper by that principal (a re-run adds
-- nothing). Columns: the paper, the ingesting agent, `human_id` (199's
-- `epigraph_operator_bound_at(agent, now())`), `prompt_snapshot_id` and
-- `snapshot_started_at` (199's `epigraph_agent_prompt_snapshot_at(agent,
-- now(), true)`: the snapshot active at the ingest and its start),
-- `workflow_id` (the `workflows` row the caller named, or NULL), `tool`
-- (`ingest_document` / `ingest_document_spine`) and `ingested_at` (the
-- ingest transaction's `now()`, the same instant as the edges it writes).
--
-- NO APPLICATION PRIVILEGE ON THE TABLE. It is ENABLEd and FORCEd with
-- policies that admit only a bypass session and a maintenance-owned definer
-- frame (356's shape), and 077's default DML grant to `epigraph_app` is
-- revoked. The request path reaches it through two definers only:
--
--   * `epigraph_record_paper_ingest(p_paper, p_agent, p_workflow, p_tool)`,
--     called by the document walk inside its own transaction, after the paper
--     row and before its commit (a walk that rolls back records nothing). It
--     computes the human and the snapshot ITSELF, so a caller can name
--     neither. It refuses 42501 unless `p_agent` is the session principal (a
--     bypass or superuser session, the operator CLI's maintenance pool, may
--     name any agent), and unless the session may read the paper and the
--     workflow, with the arms of 246's `papers_read` and 183's
--     `workflows_read` (inside the frame both tables' policies pass
--     everything, so the arms are spelled here). Returns whether it inserted.
--
--   * `epigraph_paper_ingest_records(p_paper, p_agents, p_open)`, the reader:
--     the records of `p_paper` by the agents in `p_agents`, to a session that
--     may read the paper (the same `papers_read` arms; otherwise no row). The
--     agent, human and instant go to every such reader; the workflow id only
--     to a session that may also read that workflow (183's `workflows_read`
--     arms, spelled here as in the recorder; otherwise NULL, which is also the
--     record of an ingest that named no workflow), so a group's private
--     workflow recorded on a public paper is not named to the public by the
--     reader itself, whichever caller asks; the
--     snapshot (id, model, prompt hash, start) only behind 161's
--     prompt-history gate, copied as 199 copies it (the admin assignment token
--     for token, `epigraph-db/tests/paper_ingest_records.rs` compares the
--     bodies), or to every reader when `p_open`, which the request server
--     passes from `PROMPT_SNAPSHOT_AUDIENCE` exactly as for 199. A refused
--     caller gets the row with the four snapshot columns NULL, which is also
--     the row of an agent that ran no snapshot. No prompt text is read.
--
-- TENANCY BY REFERENCE. A record has no tenancy columns of its own: it is
-- read only through the reader, which answers only a session that may read
-- its paper, and since 246 the paper row carries the tenancy of the ingest
-- that wrote it (a group's ingest writes the group's own row). So a record is
-- exactly as readable as its paper, and a re-tenanted paper takes its records
-- with it. It has no `claim_id` and no foreign key to `claims`, so 069's
-- protected set does not contain it and it needs no `tenancy_exempt` row.
-- The server also lists a record only for an ingest the caller can already
-- see (`PaperRepository::ingest_principals`), and names its workflow only to
-- a caller who can read that workflow.
--
-- WHAT A DSN HOLDER LEARNS. The writer adds nothing: the human and snapshot
-- it records are 199's answers, which the application role can already ask
-- for with `p_open = true`. The reader with `p_open = true` returns the
-- recorded snapshot to any paper reader, as 199's does; section 2 of 199
-- explains why a caller-chosen `p_open` adds no capability on that DSN.
--
-- Foreign keys: the paper ON DELETE CASCADE (the record is about it); the
-- agent ON DELETE CASCADE; the human, snapshot and workflow ON DELETE SET
-- NULL. None of them ever blocks a delete elsewhere.
--
-- REGISTERED in `crates/epigraph-cli/src/bin/tenancy_backfill.rs`
-- (`DEFERRED_DEFINER_FUNCTIONS` at 366, and the app-grant check: the request
-- DSN must EXECUTE both, or every document ingest and every paper listing
-- errors 42501) and in `elevation_arms_census.rs` (excluded: no application
-- privilege on the table, and the walk refuses an elevated request).
--
-- ===================================================================
-- 3. DEPLOY ORDER AND UNDO
--
-- Apply BEFORE a binary whose ingest walk records or whose paper listing
-- reads: without it every document ingest and every `GET /api/v1/papers`
-- with an ingest errors 42883. An older binary ignores the table.
--
-- UNDO: `docs/runbooks/366-undo.sql`, only AFTER rolling the binary back to
-- one that calls neither function. It discards every record (the entries
-- fall back to derived).
-- ===================================================================
SET LOCAL lock_timeout = '3s';

CREATE TABLE public.paper_ingest_records (
    paper_id            uuid NOT NULL REFERENCES public.papers(id) ON DELETE CASCADE,
    ingested_by         uuid NOT NULL REFERENCES public.agents(id) ON DELETE CASCADE,
    human_id            uuid REFERENCES public.agents(id) ON DELETE SET NULL,
    prompt_snapshot_id  uuid REFERENCES public.agent_prompt_snapshots(id) ON DELETE SET NULL,
    snapshot_started_at timestamptz,
    workflow_id         uuid REFERENCES public.workflows(id) ON DELETE SET NULL,
    tool                text NOT NULL CONSTRAINT paper_ingest_records_tool_present
                            CHECK (btrim(tool) <> '' AND length(tool) <= 64),
    ingested_at         timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (paper_id, ingested_by)
);
COMMENT ON TABLE public.paper_ingest_records IS
    'Migration 366: the first recorded document ingest of a paper by each principal: the '
    'agent, the human it was bound to, the prompt snapshot it ran and the ingest workflow, '
    'at the ingest. Written by epigraph_record_paper_ingest, read by '
    'epigraph_paper_ingest_records; no application privilege.';
REVOKE ALL ON public.paper_ingest_records FROM PUBLIC;

ALTER TABLE public.paper_ingest_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.paper_ingest_records FORCE ROW LEVEL SECURITY;
CREATE POLICY paper_ingest_records_privileged_read ON public.paper_ingest_records
    FOR SELECT TO PUBLIC
    USING ((SELECT public.epigraph_bypass()) OR (SELECT public.epigraph_definer_bypass()));
CREATE POLICY paper_ingest_records_privileged_insert ON public.paper_ingest_records
    FOR INSERT TO PUBLIC
    WITH CHECK ((SELECT public.epigraph_bypass()) OR (SELECT public.epigraph_definer_bypass()));

CREATE OR REPLACE FUNCTION public.epigraph_record_paper_ingest(
    p_paper uuid,
    p_agent uuid,
    p_workflow uuid,
    p_tool text)
RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_privileged boolean := public.epigraph_bypass()
                            OR EXISTS (SELECT 1 FROM pg_catalog.pg_roles r
                                        WHERE r.rolname = session_user AND r.rolsuper);
    v_groups     uuid[] := public.epigraph_session_groups();
    v_now        timestamptz := pg_catalog.now();
    v_snapshot   uuid;
    v_started    timestamptz;
    v_rows       integer := 0;
BEGIN
    IF p_paper IS NULL OR p_agent IS NULL OR p_tool IS NULL OR pg_catalog.btrim(p_tool) = '' THEN
        RAISE EXCEPTION 'epigraph_record_paper_ingest: the paper, the agent and the tool are '
                        'required'
            USING ERRCODE = '22004';
    END IF;
    IF NOT v_privileged AND p_agent IS DISTINCT FROM public.epigraph_principal_id() THEN
        RAISE EXCEPTION 'epigraph_record_paper_ingest: an ingest is recorded only for the '
                        'session''s own principal'
            USING ERRCODE = '42501';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM public.papers p
                    WHERE p.id = p_paper
                      AND (v_privileged OR p.visibility = 'public'
                           OR p.owner_group_id = ANY (v_groups))) THEN
        RAISE EXCEPTION 'epigraph_record_paper_ingest: no paper % this session may read', p_paper
            USING ERRCODE = '42501';
    END IF;
    IF p_workflow IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM public.workflows w
                        WHERE w.id = p_workflow
                          AND (v_privileged OR w.visibility = 'public'
                               OR w.owner_group_id = ANY (v_groups))) THEN
        RAISE EXCEPTION 'epigraph_record_paper_ingest: no workflow % this session may read',
                        p_workflow
            USING ERRCODE = '42501';
    END IF;

    SELECT s.snapshot_id, s.started_at INTO v_snapshot, v_started
      FROM public.epigraph_agent_prompt_snapshot_at(p_agent, v_now, true) s;

    INSERT INTO public.paper_ingest_records (paper_id, ingested_by, human_id, prompt_snapshot_id,
                                             snapshot_started_at, workflow_id, tool, ingested_at)
    VALUES (p_paper, p_agent, public.epigraph_operator_bound_at(p_agent, v_now), v_snapshot,
            v_started, p_workflow, p_tool, v_now)
    ON CONFLICT (paper_id, ingested_by) DO NOTHING;
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    RETURN v_rows > 0;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_record_paper_ingest(uuid, uuid, uuid, text)
    FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.epigraph_paper_ingest_records(
    p_paper uuid,
    p_agents uuid[],
    p_open boolean)
RETURNS TABLE (ingested_by uuid,
               human_id uuid,
               workflow_id uuid,
               ingested_at timestamptz,
               snapshot_id uuid,
               model text,
               prompt_hash text,
               started_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE
    v_principal uuid := public.epigraph_principal_id();
    v_bypass    boolean := public.epigraph_bypass();
    v_groups    uuid[] := public.epigraph_session_groups();
    v_admin     boolean;
    v_admitted  boolean;
    r           record;
BEGIN
    IF p_paper IS NULL OR p_agents IS NULL THEN
        RETURN;
    END IF;
    IF NOT ((SELECT public.epigraph_bypass())
            OR EXISTS (SELECT 1 FROM public.papers p
                        WHERE p.id = p_paper
                          AND (p.visibility = 'public'
                               OR p.owner_group_id = ANY (public.epigraph_session_groups())))) THEN
        RETURN;
    END IF;
    IF NOT COALESCE(p_open, false) THEN
        v_admin := public.epigraph_bypass()
                   OR (v_principal IS NOT NULL
                       AND CASE WHEN public.epigraph_admin_scopes_armed()
                                THEN public.epigraph_is_elevated()
                                ELSE public.epigraph_is_instance_admin(v_principal)
                           END);
    END IF;

    FOR r IN
        SELECT x.ingested_by AS agent, x.human_id AS human, x.workflow_id AS workflow,
               x.ingested_at AS at, x.prompt_snapshot_id AS snap, s.model AS snap_model,
               s.prompt_hash AS snap_hash, x.snapshot_started_at AS snap_start,
               (w.id IS NOT NULL
                AND (v_bypass OR w.visibility = 'public'
                     OR w.owner_group_id = ANY (v_groups))) AS workflow_readable
          FROM public.paper_ingest_records x
          LEFT JOIN public.agent_prompt_snapshots s ON s.id = x.prompt_snapshot_id
          LEFT JOIN public.workflows w ON w.id = x.workflow_id
         WHERE x.paper_id = p_paper
           AND x.ingested_by = ANY (p_agents)
         ORDER BY x.ingested_at, x.ingested_by
    LOOP
        v_admitted := COALESCE(p_open, false)
                      OR COALESCE(v_admin, false)
                      OR (v_principal IS NOT NULL
                          AND public.epigraph_human_of(r.agent, false) IS NOT DISTINCT FROM v_principal);
        ingested_by := r.agent;
        human_id := r.human;
        workflow_id := CASE WHEN r.workflow_readable THEN r.workflow END;
        ingested_at := r.at;
        IF v_admitted AND r.snap IS NOT NULL AND r.snap_model IS NOT NULL THEN
            snapshot_id := r.snap;
            model := r.snap_model;
            prompt_hash := r.snap_hash;
            started_at := r.snap_start;
        ELSE
            snapshot_id := NULL;
            model := NULL;
            prompt_hash := NULL;
            started_at := NULL;
        END IF;
        RETURN NEXT;
    END LOOP;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_paper_ingest_records(uuid, uuid[], boolean)
    FROM PUBLIC;

-- ===================================================================
-- OWNERSHIP AND GRANTS, guarded as every such block since 060 is. 077's
-- default privileges hand the application role DML on a new table: taken
-- back here, all of it.
-- ===================================================================
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_record_paper_ingest(uuid, uuid, uuid, text) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_paper_ingest_records(uuid, uuid[], boolean) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_record_paper_ingest(uuid, uuid, uuid, '
                'text) TO epigraph_maintenance';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_paper_ingest_records(uuid, uuid[], '
                'boolean) TO epigraph_maintenance';
        -- The definers run as this role, so it holds the DML they issue (no
        -- UPDATE or DELETE: a record is never changed; its paper's delete
        -- cascades as the table owner).
        EXECUTE 'GRANT SELECT, INSERT ON public.paper_ingest_records TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 366 paper ingest '
                     'record definers are owned by the migrating role.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'REVOKE ALL ON public.paper_ingest_records FROM epigraph_app';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_record_paper_ingest(uuid, uuid, uuid, '
                'text) TO epigraph_app';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_paper_ingest_records(uuid, uuid[], '
                'boolean) TO epigraph_app';
    END IF;
END $$;
