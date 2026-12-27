-- 494: an `experiments` row can describe a run: what kind it is, the run it is
-- part of, its conditions, who operated it, how it came out, and every
-- recorded revision of those (backlog 4e639884).
--
-- ===================================================================
-- 1. WHAT THIS FILE DOES
-- ===================================================================
--
--   1. Columns on `experiments`, none of which names a protocol or a plan:
--        kind                 experiment | measurement | synthesis | simulation
--                             | analysis | campaign (existing rows: experiment)
--        parent_run_id        the run this one is part of
--        idempotency_key      unique per owner group
--        conditions           a JSON object
--        operator_agent_ids   the agents that did the work
--        controller_agent_id  the agent in charge
--        outcome, outcome_details
--        revision             how many revisions are recorded; 0 is a row whose
--                             writer records none (the experiment loop, the CLIs)
--        revision_hash        BLAKE3 of the current revision's record
--        revision_signature, revision_signer_id
--                             the signature over that hash, or neither
--   2. `hypothesis_id` may be NULL. A run WITH a hypothesis carries its claim's
--      tenancy, as before (426). A run without one is gated on its OWN pair,
--      which its writer must state (RUN01, 23502, when it does not); the row
--      policy then decides whether the writer may write that group. It follows
--      nothing: moving it to another group is an operator act.
--   3. `experiments_run_guard` (BEFORE INSERT OR UPDATE):
--        * the parent must be a run the session reads, and may write into. A
--          missing parent and an unreadable one get the same answer (RUN02,
--          23503); a readable one it may not write is RUN03 (42501);
--        * kind, parent and idempotency key never change (RUN04, 42501). A
--          parent exists before its child and is never re-pointed, so the
--          parents form a forest;
--        * the revised columns (conditions, operator_agent_ids,
--          controller_agent_id, outcome, outcome_details) change only together
--          with the next revision (RUN05, 55000), and the revision only steps by
--          one (RUN06, 55000). Status and times still change on their own;
--        * a run that moves to a group which already uses its idempotency key
--          keeps its new owner and loses the key. A re-tenant must never fail on
--          a key, and the key has done its work once the run exists.
--   4. Each revision is one `provenance_log` row: record_type `experiment`,
--      action `revise`, the whole record in `patch_payload`, its hash in
--      `content_hash` and the signature in `provenance_sig` (empty when
--      unsigned). The ledger is append-only already (421).
--        * `provenance_log_run_revision_guard` admits only a row that matches
--          the run's current revision and hash (RUN07, 55000), and an index
--          admits one row per run and revision.
--        * `experiments_revision_recorded`, checked at COMMIT, refuses a run
--          whose current revision has no ledger row (RUN08, 55000).
--      So a session that may only READ a run cannot add a revision to it: the
--      run's row has to change first, which needs the owner group writable.
--   5. `epigraph_provenance_record_tenancy` (472's body, md5-guarded) gains an
--      `experiment` arm, and `experiments_provenance_log_inherit_tenancy` makes
--      the rows follow the run (457's function: a revision written while the run
--      was private stays with its group when the run is published).
--   6. `epigraph_agent_principal_reason` (475's body with 478's `source_artifacts`
--      arm, md5-guarded) counts an
--      operator, a controller and a signer of a run as a principal.
--
-- NOT changed: any existing row's values; 426's follow of the hypothesis, its
-- row guard, the row policies and the grants; `experiment_results`; the
-- protocol columns, which no revision covers.
--
-- ===================================================================
-- 2. DEPLOY AND UNDO
-- ===================================================================
--
-- Before the binary built with it: that binary reads these columns. An older
-- binary runs unchanged on a migrated database as long as no run without a
-- hypothesis exists; one that lists experiments of a hypothesis never meets one.
--
-- Locks: SHARE ROW EXCLUSIVE on `agents` and `provenance_log` (writers wait),
-- ACCESS EXCLUSIVE on `experiments`. The column additions do not rewrite the
-- table (a constant default); the CHECKs scan `experiments` and the ledger index
-- scans `provenance_log` once, so time it against the size of that table. A lock
-- not taken within 3 s aborts the file with nothing changed.
--
-- Undo: `docs/runbooks/494-undo.sql`, before 475's, 472's, 457's, 426's and
-- 421's. It refuses while a run without a hypothesis exists.

SET LOCAL lock_timeout = '3s';

LOCK TABLE public.agents IN SHARE ROW EXCLUSIVE MODE;
LOCK TABLE public.experiments IN ACCESS EXCLUSIVE MODE;
LOCK TABLE public.provenance_log IN SHARE ROW EXCLUSIVE MODE;

DO $$
DECLARE r record; v_md5 text;
BEGIN
    FOR r IN SELECT * FROM (VALUES
        ('public.epigraph_experiment_inherit_tenancy()', '20522b2892c8b3627b0f9bc5aa190fb0'),
        ('public.epigraph_provenance_record_tenancy(text, uuid)',
         'aaffabe02d6907082ed7c9ae507a6a9b'),
        ('public.epigraph_agent_principal_reason(uuid)',
         'f71658877ca57507c79c9f4e53cb898a')) AS x(sig, md5)
    LOOP
        SELECT pg_catalog.md5(p.prosrc) INTO v_md5 FROM pg_catalog.pg_proc p
         WHERE p.oid = pg_catalog.to_regprocedure(r.sig);
        IF v_md5 IS DISTINCT FROM r.md5 THEN
            RAISE EXCEPTION '494: % (prosrc md5 %) is not the body 494 builds on; another '
                            'migration re-stated it; nothing was changed',
                            r.sig, COALESCE(v_md5, '(absent)')
                USING ERRCODE = '55000',
                      HINT = 'Re-state the MERGED body in a later migration instead.';
        END IF;
    END LOOP;
END $$;

-- ===================================================================
-- 1. THE COLUMNS
-- ===================================================================
ALTER TABLE public.experiments
    ALTER COLUMN hypothesis_id DROP NOT NULL,
    ADD COLUMN kind text NOT NULL DEFAULT 'experiment',
    ADD COLUMN parent_run_id uuid,
    ADD COLUMN idempotency_key text,
    ADD COLUMN conditions jsonb,
    ADD COLUMN operator_agent_ids uuid[],
    ADD COLUMN controller_agent_id uuid,
    ADD COLUMN outcome text,
    ADD COLUMN outcome_details jsonb,
    ADD COLUMN revision integer NOT NULL DEFAULT 0,
    ADD COLUMN revision_hash bytea,
    ADD COLUMN revision_signature bytea,
    ADD COLUMN revision_signer_id uuid;

ALTER TABLE public.experiments
    ADD CONSTRAINT experiments_kind_check CHECK (kind IN
        ('experiment', 'measurement', 'synthesis', 'simulation', 'analysis', 'campaign')),
    ADD CONSTRAINT experiments_parent_run_fkey
        FOREIGN KEY (parent_run_id) REFERENCES public.experiments(id) ON DELETE RESTRICT,
    ADD CONSTRAINT experiments_controller_agent_fkey
        FOREIGN KEY (controller_agent_id) REFERENCES public.agents(id) ON DELETE RESTRICT,
    ADD CONSTRAINT experiments_revision_signer_fkey
        FOREIGN KEY (revision_signer_id) REFERENCES public.agents(id) ON DELETE RESTRICT,
    ADD CONSTRAINT experiments_idempotency_key_check
        CHECK (char_length(idempotency_key) BETWEEN 1 AND 200),
    ADD CONSTRAINT experiments_conditions_check
        CHECK (jsonb_typeof(conditions) = 'object'),
    ADD CONSTRAINT experiments_operator_agents_check
        CHECK (cardinality(operator_agent_ids) BETWEEN 1 AND 64
               AND array_position(operator_agent_ids, NULL) IS NULL),
    ADD CONSTRAINT experiments_outcome_check
        CHECK (char_length(outcome) BETWEEN 1 AND 500),
    ADD CONSTRAINT experiments_outcome_details_check
        CHECK (jsonb_typeof(outcome_details) = 'object'),
    ADD CONSTRAINT experiments_revision_check
        CHECK (revision >= 0
               AND (revision = 0) = (revision_hash IS NULL)
               AND (revision_hash IS NULL OR octet_length(revision_hash) = 32)),
    ADD CONSTRAINT experiments_revision_signature_check
        CHECK ((revision_signature IS NULL) = (revision_signer_id IS NULL)
               AND (revision_signature IS NULL
                    OR (revision > 0 AND octet_length(revision_signature) = 64))),
    -- What a revision covers is recorded from the first value on.
    ADD CONSTRAINT experiments_revised_columns_are_recorded
        CHECK (revision > 0
               OR (conditions IS NULL AND operator_agent_ids IS NULL
                   AND controller_agent_id IS NULL AND outcome IS NULL
                   AND outcome_details IS NULL));

CREATE UNIQUE INDEX experiments_owner_idempotency_key_idx
    ON public.experiments (owner_group_id, idempotency_key) WHERE idempotency_key IS NOT NULL;
CREATE INDEX experiments_parent_run_idx
    ON public.experiments (parent_run_id) WHERE parent_run_id IS NOT NULL;
CREATE UNIQUE INDEX provenance_log_run_revision_idx
    ON public.provenance_log (record_id, ((patch_payload ->> 'revision')::integer))
    WHERE record_type = 'experiment';

-- ===================================================================
-- 2. THE STAMP: 426's body, and a run without a hypothesis
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_experiment_inherit_tenancy()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE g uuid; v character varying(16);
BEGIN
    -- 494: a run without a hypothesis is gated on its own pair, which its writer
    -- states. Nothing is assumed: no default owner is ever right for a team's run.
    IF NEW.hypothesis_id IS NULL THEN
        IF NEW.owner_group_id IS NULL OR NEW.visibility IS NULL THEN
            RAISE EXCEPTION 'RUN01: a run without a hypothesis must state its owner_group_id '
                            'and visibility'
                USING ERRCODE = '23502';
        END IF;
        RETURN NEW;
    END IF;
    SELECT c.owner_group_id, c.visibility INTO g, v
      FROM public.claims c WHERE c.id = NEW.hypothesis_id
       FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'epigraph tenancy: experiments.hypothesis_id=% names no claim',
                        NEW.hypothesis_id
            USING ERRCODE = '23503';
    END IF;
    NEW.owner_group_id := g;
    NEW.visibility     := v;
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_experiment_inherit_tenancy() FROM PUBLIC;

-- ===================================================================
-- 3. THE ROW GUARD
-- ===================================================================
-- Invoker: the parent and the key are read as the session reads them. Inside
-- 426's follow that is the maintenance owner, which reads every run.
CREATE FUNCTION public.epigraph_run_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_owner uuid;
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.revision NOT IN (0, 1) THEN
            RAISE EXCEPTION 'RUN06: a new run is at revision 0 or 1, not %', NEW.revision
                USING ERRCODE = '55000';
        END IF;
        IF NEW.parent_run_id IS NOT NULL THEN
            SELECT x.owner_group_id INTO v_owner
              FROM public.experiments x WHERE x.id = NEW.parent_run_id;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'RUN02: parent_run_id=% names no run', NEW.parent_run_id
                    USING ERRCODE = '23503';
            END IF;
            IF NOT public.epigraph_session_is_privileged_writer()
               AND NOT v_owner = ANY (COALESCE(public.epigraph_writable_groups()::uuid[],
                                               '{}'::uuid[])) THEN
                RAISE EXCEPTION 'RUN03: no write authority over the group that owns parent run %',
                                NEW.parent_run_id
                    USING ERRCODE = '42501';
            END IF;
        END IF;
        RETURN NEW;
    END IF;

    IF (OLD.kind, OLD.parent_run_id, OLD.idempotency_key)
       IS DISTINCT FROM (NEW.kind, NEW.parent_run_id, NEW.idempotency_key) THEN
        RAISE EXCEPTION 'RUN04: the kind, parent and idempotency key of run % never change', OLD.id
            USING ERRCODE = '42501';
    END IF;
    IF NEW.revision IS DISTINCT FROM OLD.revision THEN
        IF NEW.revision <> OLD.revision + 1 THEN
            RAISE EXCEPTION 'RUN06: run % is at revision %; the next is %, not %',
                            OLD.id, OLD.revision, OLD.revision + 1, NEW.revision
                USING ERRCODE = '55000';
        END IF;
    ELSIF (OLD.conditions, OLD.operator_agent_ids, OLD.controller_agent_id, OLD.outcome,
           OLD.outcome_details, OLD.revision_hash, OLD.revision_signature, OLD.revision_signer_id)
          IS DISTINCT FROM
          (NEW.conditions, NEW.operator_agent_ids, NEW.controller_agent_id, NEW.outcome,
           NEW.outcome_details, NEW.revision_hash, NEW.revision_signature, NEW.revision_signer_id)
    THEN
        RAISE EXCEPTION 'RUN05: the recorded columns of run % change only with its next revision',
                        OLD.id
            USING ERRCODE = '55000';
    END IF;
    IF NEW.idempotency_key IS NOT NULL
       AND OLD.owner_group_id IS DISTINCT FROM NEW.owner_group_id
       AND EXISTS (SELECT 1 FROM public.experiments x
                    WHERE x.owner_group_id = NEW.owner_group_id
                      AND x.idempotency_key = NEW.idempotency_key
                      AND x.id <> NEW.id) THEN
        NEW.idempotency_key := NULL;
    END IF;
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_run_guard() FROM PUBLIC;
CREATE TRIGGER experiments_run_guard
    BEFORE INSERT OR UPDATE ON public.experiments
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_run_guard();

-- ===================================================================
-- 4. THE LEDGER ROW OF A REVISION
-- ===================================================================
CREATE FUNCTION public.epigraph_run_revision_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NEW.action IS DISTINCT FROM 'revise'
       OR NOT EXISTS (
           SELECT 1 FROM public.experiments x
            WHERE x.id = NEW.record_id
              AND x.revision > 0
              AND to_jsonb(x.revision) = NEW.patch_payload -> 'revision'
              AND x.revision_hash = NEW.content_hash
              AND COALESCE(x.revision_signature, ''::bytea) = NEW.provenance_sig) THEN
        RAISE EXCEPTION 'RUN07: a ledger row about run % must be the record of its current '
                        'revision', NEW.record_id
            USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_run_revision_guard() FROM PUBLIC;
CREATE TRIGGER provenance_log_run_revision_guard
    BEFORE INSERT ON public.provenance_log
    FOR EACH ROW WHEN (NEW.record_type = 'experiment')
    EXECUTE FUNCTION public.epigraph_run_revision_guard();

CREATE FUNCTION public.epigraph_run_revision_recorded()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.provenance_log p
                    WHERE p.record_type = 'experiment'
                      AND p.record_id = NEW.id
                      AND (p.patch_payload ->> 'revision')::integer = NEW.revision
                      AND p.content_hash = NEW.revision_hash) THEN
        RAISE EXCEPTION 'RUN08: revision % of run % has no record in the ledger',
                        NEW.revision, NEW.id
            USING ERRCODE = '55000';
    END IF;
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_run_revision_recorded() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER experiments_revision_recorded
    AFTER INSERT OR UPDATE OF revision ON public.experiments
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW WHEN (NEW.revision > 0)
    EXECUTE FUNCTION public.epigraph_run_revision_recorded();

-- ===================================================================
-- 5. THE LEDGER ROWS' TENANCY: 472's oracle plus the run arm, and the follow
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_provenance_record_tenancy(p_type text, p_id uuid)
RETURNS TABLE (g uuid, v character varying(16), co uuid)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF p_type = 'claim' THEN
        RETURN QUERY SELECT c.owner_group_id, c.visibility, NULL::uuid
                       FROM public.claims c WHERE c.id = p_id FOR SHARE;
    ELSIF p_type = 'evidence' THEN
        RETURN QUERY SELECT e.owner_group_id, e.visibility, NULL::uuid
                       FROM public.evidence e WHERE e.id = p_id FOR SHARE;
    ELSIF p_type = 'trace' THEN
        RETURN QUERY SELECT t.owner_group_id, t.visibility, NULL::uuid
                       FROM public.reasoning_traces t WHERE t.id = p_id FOR SHARE;
    ELSIF p_type = 'frame' THEN
        RETURN QUERY SELECT f.owner_group_id, f.visibility, NULL::uuid
                       FROM public.frames f WHERE f.id = p_id FOR SHARE;
    ELSIF p_type = 'edge' THEN
        RETURN QUERY SELECT e.owner_group_id, e.visibility, e.co_owner_group_id
                       FROM public.edges e WHERE e.id = p_id FOR SHARE;
    ELSIF p_type = 'agent' THEN
        RETURN QUERY SELECT COALESCE(a.scope_group_id,
                                     '00000000-0000-0000-0000-000000000000'::uuid),
                            (CASE WHEN a.scope_group_id IS NULL THEN 'public'
                                  ELSE 'group' END)::character varying(16),
                            NULL::uuid
                       FROM public.agents a WHERE a.id = p_id FOR SHARE;
    ELSIF p_type = 'analysis' THEN
        -- 472: an analysis carries the tenancy of the claims it concludes on.
        RETURN QUERY SELECT a.owner_group_id, a.visibility, NULL::uuid
                       FROM public.analyses a WHERE a.id = p_id FOR SHARE;
    ELSIF p_type = 'experiment' THEN
        -- 494: a run's recorded revisions carry the run's own tenancy.
        RETURN QUERY SELECT x.owner_group_id, x.visibility, NULL::uuid
                       FROM public.experiments x WHERE x.id = p_id FOR SHARE;
    END IF;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_provenance_record_tenancy(text, uuid) FROM PUBLIC;

CREATE TRIGGER experiments_provenance_log_inherit_tenancy
    AFTER UPDATE ON public.experiments
    FOR EACH ROW
    WHEN ((OLD.owner_group_id, OLD.visibility)
          IS DISTINCT FROM (NEW.owner_group_id, NEW.visibility))
    EXECUTE FUNCTION public.epigraph_provenance_log_follow('experiment');

-- ===================================================================
-- 6. WHO IS A PRINCIPAL: 475's body, with the `source_artifacts` arm as 478
-- rewrote it, plus the run arms
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_agent_principal_reason(p_agent uuid)
RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT public.epigraph_definer_bypass() THEN
        RAISE EXCEPTION 'epigraph tenancy: the principal test requires a maintenance-role '
                        'owner; refusing to run RLS-filtered'
              USING ERRCODE = '42501';
    END IF;
    RETURN CASE
        WHEN EXISTS (SELECT 1 FROM public.agents x
                      WHERE x.id = p_agent AND x.key_kind <> 'seed-derived')
            THEN 'the holder of its own key'
        WHEN EXISTS (SELECT 1 FROM public.agents x
                      WHERE x.id = p_agent AND x.agent_type = 'role')
            THEN 'a role node'
        WHEN EXISTS (SELECT 1 FROM public.system_agents x WHERE x.agent_id = p_agent)
            THEN 'a registered system identity'
        WHEN EXISTS (SELECT 1 FROM public.oauth_clients x WHERE x.agent_id = p_agent)
            THEN 'an OAuth principal'
        WHEN EXISTS (SELECT 1 FROM public.human_operators x WHERE x.agent_id = p_agent)
            THEN 'a registered person'
        WHEN EXISTS (SELECT 1 FROM public.operator_links x WHERE x.agent_id = p_agent OR x.operator_id = p_agent)
            THEN 'an end of an operator link'
        WHEN EXISTS (SELECT 1 FROM public.author_binding_clients x WHERE x.agent_id = p_agent OR x.operator_id = p_agent)
            THEN 'an end of an author binding'
        WHEN EXISTS (SELECT 1 FROM public.group_memberships x WHERE x.agent_id = p_agent)
            THEN 'a member of a group'
        WHEN EXISTS (SELECT 1 FROM public.platform_roles x WHERE x.role_node_id = p_agent)
            THEN 'a role node'
        WHEN EXISTS (SELECT 1 FROM public.role_assignments x WHERE x.holder_person_id = p_agent OR x.granted_by = p_agent)
            THEN 'a role''s holder or grantor'
        WHEN EXISTS (SELECT 1 FROM public.role_agents x WHERE x.agent_id = p_agent)
            THEN 'an agent attached to a role'
        WHEN EXISTS (SELECT 1 FROM public.instance_admins x WHERE x.agent_id = p_agent)
            THEN 'an instance admin'
        WHEN EXISTS (SELECT 1 FROM public.agent_keys x WHERE x.agent_id = p_agent)
            THEN 'the holder of a key'
        WHEN EXISTS (SELECT 1 FROM public.agent_scopes x WHERE x.agent_id = p_agent)
            THEN 'an agent with declared scopes'
        WHEN EXISTS (SELECT 1 FROM public.agent_prompt_snapshots x WHERE x.agent_id = p_agent)
            THEN 'a host-registered agent identity'
        WHEN EXISTS (SELECT 1 FROM public.agent_succession x WHERE x.child_agent_id = p_agent OR x.parent_agent_id = p_agent)
            THEN 'an agent in a succession'
        WHEN EXISTS (SELECT 1 FROM public.person_authenticators x WHERE x.person_agent_id = p_agent)
            THEN 'the holder of an authenticator'
        WHEN EXISTS (SELECT 1 FROM public.agent_identity_links x WHERE x.human_agent_id = p_agent)
            THEN 'the person an author record is linked to'
        WHEN EXISTS (SELECT 1 FROM public.claims x WHERE x.agent_id = p_agent)
            THEN 'the author of a claim'
        WHEN EXISTS (SELECT 1 FROM public.claims x WHERE x.signer_id = p_agent)
            THEN 'the signer of a claim'
        WHEN EXISTS (SELECT 1 FROM public.evidence x WHERE x.signer_id = p_agent)
            THEN 'the signer of evidence'
        WHEN EXISTS (SELECT 1 FROM public.edges x WHERE x.signer_id = p_agent)
            THEN 'the signer of an edge'
        WHEN EXISTS (SELECT 1 FROM public.claim_encryption x WHERE x.pre_seal_signer_id = p_agent)
            THEN 'the signer of a sealed claim'
        WHEN EXISTS (SELECT 1 FROM public.evidence_encryption x WHERE x.pre_seal_signer_id = p_agent)
            THEN 'the signer of sealed evidence'
        WHEN EXISTS (SELECT 1 FROM public.claim_signature_revocations x WHERE x.previous_signer_id = p_agent OR x.revoked_by = p_agent)
            THEN 'the signer or revoker of a withdrawn signature'
        WHEN EXISTS (SELECT 1 FROM public.mass_functions x WHERE x.source_agent_id = p_agent)
            THEN 'the source of a belief input'
        WHEN EXISTS (SELECT 1 FROM public.challenges x WHERE x.challenger_id = p_agent OR x.resolved_by = p_agent)
            THEN 'the author or resolver of a challenge'
        WHEN EXISTS (SELECT 1 FROM public.analyses x WHERE x.agent_id = p_agent)
            THEN 'the author of an analysis'
        WHEN EXISTS (SELECT 1 FROM public.experiments x WHERE x.created_by = p_agent)
            THEN 'the author of an experiment'
        WHEN EXISTS (SELECT 1 FROM public.experiments x
                      WHERE x.controller_agent_id = p_agent
                         OR x.operator_agent_ids @> ARRAY[p_agent])
            THEN 'an operator or the controller of a run'
        WHEN EXISTS (SELECT 1 FROM public.experiments x WHERE x.revision_signer_id = p_agent)
            THEN 'the signer of a run'
        WHEN EXISTS (SELECT 1 FROM public.perspectives x WHERE x.owner_agent_id = p_agent)
            THEN 'the owner of a perspective'
        WHEN EXISTS (SELECT 1 FROM public.paper_ingest_records x WHERE x.ingested_by = p_agent OR x.human_id = p_agent)
            THEN 'the principal of an ingest'
        WHEN EXISTS (SELECT 1 FROM public.workflow_executions x WHERE x.created_by = p_agent)
            THEN 'the author of a workflow run'
        WHEN EXISTS (SELECT 1 FROM public.agent_identity_links x WHERE x.approved_by = p_agent OR x.revoked_by = p_agent)
            THEN 'the approver or revoker of an author link'
        WHEN EXISTS (SELECT 1 FROM public.agent_keys x WHERE x.revoked_by = p_agent)
            THEN 'the revoker of a key'
        WHEN EXISTS (SELECT 1 FROM public.group_invitations x WHERE x.invited_by = p_agent OR x.invitee_agent_id = p_agent)
            THEN 'an end of a group invitation'
        WHEN EXISTS (SELECT 1 FROM public.groups x WHERE x.created_by_agent_id = p_agent)
            THEN 'the creator of a group'
        WHEN EXISTS (SELECT 1 FROM public.person_team_groups x WHERE x.created_by = p_agent)
            THEN 'the creator of a team'
        WHEN EXISTS (SELECT 1 FROM public.instance_admins x WHERE x.granted_by = p_agent)
            THEN 'the grantor of an instance admin'
        WHEN EXISTS (SELECT 1 FROM public.passkey_enrollments x WHERE x.person_agent_id = p_agent)
            THEN 'a person enrolling a passkey'
        WHEN EXISTS (SELECT 1 FROM public.team_authority_readers x WHERE x.agent_id = p_agent)
            THEN 'a team authority reader'
        WHEN EXISTS (SELECT 1 FROM public.elevated_access x WHERE x.person_agent_id = p_agent)
            THEN 'a person with elevated access'
        WHEN EXISTS (SELECT 1 FROM public.elevation_sessions x WHERE x.person_agent_id = p_agent)
            THEN 'a person with an elevation session'
        WHEN EXISTS (SELECT 1 FROM public.elevation_tickets x WHERE x.person_agent_id = p_agent)
            THEN 'a person with an elevation ticket'
        WHEN EXISTS (SELECT 1 FROM public.pending_admin_acts x WHERE x.proposed_by = p_agent)
            THEN 'the proposer of an administrative act'
        WHEN EXISTS (SELECT 1 FROM public.admin_borrow_acts x WHERE x.caller = p_agent OR x.server_agent = p_agent)
            THEN 'an end of an administrative borrow'
        WHEN EXISTS (SELECT 1 FROM public.claim_versions x WHERE x.created_by = p_agent)
            THEN 'the author of a claim version'
        WHEN EXISTS (SELECT 1 FROM public.claims x WHERE x.retired_by = p_agent)
            THEN 'the principal who retired a claim'
        WHEN EXISTS (SELECT 1 FROM public.claims x WHERE x.candidate_decided_by = p_agent)
            THEN 'the reviewer of a claim'
        WHEN EXISTS (SELECT 1 FROM public.edges x WHERE x.candidate_decided_by = p_agent)
            THEN 'the reviewer of an edge'
        WHEN EXISTS (SELECT 1 FROM public.match_candidates x WHERE x.decided_by = p_agent)
            THEN 'the reviewer of a match'
        WHEN EXISTS (SELECT 1 FROM public.claim_withdrawals x WHERE x.retired_by = p_agent OR x.reverted_by = p_agent)
            THEN 'the principal of a claim withdrawal'
        WHEN EXISTS (SELECT 1 FROM public.mass_functions x WHERE x.retracted_by = p_agent)
            THEN 'the principal who retracted a belief input'
        WHEN EXISTS (SELECT 1 FROM public.evidence_visibility_pins x WHERE x.pinned_by = p_agent)
            THEN 'the principal of an evidence pin'
        WHEN EXISTS (SELECT 1 FROM public.privatization_plans x WHERE x.created_by = p_agent OR x.approved_by = p_agent OR x.dispatched_by = p_agent)
            THEN 'the principal of a visibility plan'
        WHEN EXISTS (SELECT 1 FROM public.privatization_audit x WHERE x.actor_agent_id = p_agent)
            THEN 'the actor of a visibility change'
        WHEN EXISTS (SELECT 1 FROM public.paper_correction_audit x WHERE x.principal_id = p_agent)
            THEN 'the principal of a paper correction'
        WHEN EXISTS (SELECT 1 FROM public.paper_merges x WHERE x.principal_id = p_agent)
            THEN 'the principal of a paper merge'
        WHEN EXISTS (SELECT 1 FROM public.workflow_outcome_reports x WHERE x.reporter_id = p_agent)
            THEN 'the reporter of a workflow outcome'
        WHEN EXISTS (SELECT 1 FROM public.bug_report_intake_marks x WHERE x.reporter_id = p_agent)
            THEN 'the reporter of a bug'
        WHEN EXISTS (SELECT 1 FROM public.activities x WHERE x.agent_id = p_agent)
            THEN 'the agent of an activity'
        WHEN EXISTS (SELECT 1 FROM public.agent_spans x WHERE x.agent_id = p_agent OR x.user_id = p_agent)
            THEN 'an end of an agent span'
        WHEN EXISTS (SELECT 1 FROM public.agent_state_history x WHERE x.agent_id = p_agent OR x.changed_by = p_agent)
            THEN 'an end of an agent state change'
        WHEN EXISTS (SELECT 1 FROM public.agent_capabilities x WHERE x.agent_id = p_agent)
            THEN 'an agent with declared capabilities'
        WHEN EXISTS (SELECT 1 FROM public.recall_events x WHERE x.agent_id = p_agent)
            THEN 'the principal of a recall'
        WHEN EXISTS (SELECT 1 FROM public.security_events x WHERE x.agent_id = p_agent)
            THEN 'the principal of a security event'
        WHEN EXISTS (SELECT 1 FROM (SELECT NULL::uuid AS agent_id) absent
                      WHERE EXISTS (SELECT 1 FROM public.source_artifacts WHERE agent_id = p_agent))
            THEN 'the owner of a source artifact'
        WHEN EXISTS (SELECT 1 FROM public.tasks x WHERE x.assigned_agent = p_agent)
            THEN 'the agent a task is assigned to'
        WHEN EXISTS (SELECT 1 FROM public.webhook_subscriptions x WHERE x.agent_id = p_agent)
            THEN 'the owner of a webhook subscription'
        ELSE NULL
    END;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_agent_principal_reason(uuid) FROM PUBLIC;

-- ===================================================================
-- 7. OWNERSHIP (guarded on the role, as 426's), COMMENTS
-- ===================================================================
DO $$
DECLARE f text;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        FOREACH f IN ARRAY ARRAY[
            'epigraph_experiment_inherit_tenancy()',
            'epigraph_provenance_record_tenancy(text, uuid)',
            'epigraph_agent_principal_reason(uuid)'] LOOP
            EXECUTE 'ALTER FUNCTION public.' || f || ' OWNER TO epigraph_maintenance';
        END LOOP;
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 494 definer '
                     'bodies stay owned by the migration runner.';
    END IF;
END $$;

COMMENT ON COLUMN public.experiments.hypothesis_id IS
    'The claim this run tests, whose tenancy it carries. NULL: the run is gated on its own '
    'owner_group_id and visibility (migration 494).';
COMMENT ON COLUMN public.experiments.parent_run_id IS
    'The run this one is part of. Never changes. The two may have different owners, so a reader '
    'of one may not be a reader of the other (migration 494).';
COMMENT ON COLUMN public.experiments.idempotency_key IS
    'Chosen by the writer; one run per owner group and key. Cleared when the run moves to a group '
    'that already uses it (migration 494).';
COMMENT ON COLUMN public.experiments.revision IS
    'How many revisions of the recorded columns the ledger holds; 0 for a row whose writer '
    'records none. Each is a provenance_log row of record_type experiment (migration 494).';
COMMENT ON COLUMN public.experiments.revision_hash IS
    'BLAKE3 of the current revision''s record; equals content_hash of its provenance_log row '
    '(migration 494).';
