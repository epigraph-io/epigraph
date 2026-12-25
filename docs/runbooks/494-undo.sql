-- ===================================================================
-- 494-undo.sql: take migration 494 (the run columns of `experiments`, a run
-- without a hypothesis, and recorded revisions) back out, in ONE transaction,
-- on the migration (superuser or maintenance) DSN.
--
-- ROLL THE BINARY BACK FIRST. A binary built with 494 reads the columns this
-- file drops.
--
-- WHAT IT DOES: drops 494's triggers, its three functions, its indexes,
-- constraints and twelve columns; makes `hypothesis_id` NOT NULL again; restores
-- 426's `epigraph_experiment_inherit_tenancy`, 472's
-- `epigraph_provenance_record_tenancy` and, where the function still exists,
-- `epigraph_agent_principal_reason` as 478 left it (475's body with 478's
-- `source_artifacts` arm), byte for byte.
--
-- IT REFUSES (55000, nothing changed)
--   * while a run without a hypothesis exists: the row has no parent whose
--     tenancy it could carry. Export those runs and decide what becomes of them;
--   * when a function it restores holds neither 494's body nor the older one: a
--     later migration re-stated it. Undo that one first.
--
-- WHAT IT LEAVES: every `provenance_log` row about a run. The ledger is
-- append-only; the rows keep the pair they have, hold the whole record, and
-- follow the run no longer. 494's `_sqlx_migrations` row stays: re-introducing
-- the columns is a NEW migration, never a re-run of 494.
--
-- ORDER: before the undos of 478, 475, 472, 457, 426 and 421, whose bodies or
-- columns this file restores or reads (478's undo rewrites the arm this file
-- expects). Idempotent.
-- ===================================================================

BEGIN;
SET LOCAL lock_timeout = '3s';
LOCK TABLE public.experiments IN ACCESS EXCLUSIVE MODE;

DO $$
DECLARE r record; v_md5 text; n bigint;
BEGIN
    FOR r IN SELECT * FROM (VALUES
        ('public.epigraph_experiment_inherit_tenancy()', false,
         ARRAY['631e045f550b980356d18d4a8627b597', '20522b2892c8b3627b0f9bc5aa190fb0']),
        ('public.epigraph_provenance_record_tenancy(text, uuid)', false,
         ARRAY['9d5efe547f4503fb687b5a54cd099b1a', 'aaffabe02d6907082ed7c9ae507a6a9b']),
        ('public.epigraph_agent_principal_reason(uuid)', true,
         ARRAY['3a70313ab8905ed2b7aea5b997049936', 'f71658877ca57507c79c9f4e53cb898a'])) AS x(sig, may_be_gone, md5s)
    LOOP
        SELECT pg_catalog.md5(p.prosrc) INTO v_md5 FROM pg_catalog.pg_proc p
         WHERE p.oid = pg_catalog.to_regprocedure(r.sig);
        CONTINUE WHEN v_md5 IS NULL AND r.may_be_gone;
        IF v_md5 IS NULL OR v_md5 <> ALL (r.md5s) THEN
            RAISE EXCEPTION '494-undo: % (prosrc md5 %) is neither 494''s body nor the one this '
                            'file restores: a later migration re-stated it. Undo that migration '
                            'first; nothing was changed', r.sig, COALESCE(v_md5, '(absent)')
                USING ERRCODE = '55000';
        END IF;
    END LOOP;
    SELECT count(*) INTO n FROM public.experiments WHERE hypothesis_id IS NULL;
    IF n > 0 THEN
        RAISE EXCEPTION '494-undo: % run(s) have no hypothesis, so nothing decides their '
                        'tenancy without 494; nothing was changed', n
            USING ERRCODE = '55000';
    END IF;
END $$;

DROP TRIGGER IF EXISTS experiments_provenance_log_inherit_tenancy ON public.experiments;
DROP TRIGGER IF EXISTS experiments_revision_recorded ON public.experiments;
DROP TRIGGER IF EXISTS experiments_run_guard ON public.experiments;
DROP TRIGGER IF EXISTS provenance_log_run_revision_guard ON public.provenance_log;
DROP FUNCTION IF EXISTS public.epigraph_run_guard();
DROP FUNCTION IF EXISTS public.epigraph_run_revision_guard();
DROP FUNCTION IF EXISTS public.epigraph_run_revision_recorded();

-- 426's stamp, byte for byte.
CREATE OR REPLACE FUNCTION public.epigraph_experiment_inherit_tenancy()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE g uuid; v character varying(16);
BEGIN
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

-- 472's oracle, byte for byte.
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
    END IF;
END $$;

-- 475's rule, byte for byte, unless 475 is undone already.
DO $undo$
BEGIN
    IF pg_catalog.to_regprocedure('public.epigraph_agent_principal_reason(uuid)') IS NULL THEN
        RETURN;
    END IF;
    EXECUTE $body$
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
$body$;
END $undo$;

DROP INDEX IF EXISTS public.provenance_log_run_revision_idx;
DROP INDEX IF EXISTS public.experiments_parent_run_idx;
DROP INDEX IF EXISTS public.experiments_owner_idempotency_key_idx;
ALTER TABLE public.experiments
    DROP CONSTRAINT IF EXISTS experiments_revised_columns_are_recorded,
    DROP CONSTRAINT IF EXISTS experiments_revision_signature_check,
    DROP CONSTRAINT IF EXISTS experiments_revision_check,
    DROP CONSTRAINT IF EXISTS experiments_outcome_details_check,
    DROP CONSTRAINT IF EXISTS experiments_outcome_check,
    DROP CONSTRAINT IF EXISTS experiments_operator_agents_check,
    DROP CONSTRAINT IF EXISTS experiments_conditions_check,
    DROP CONSTRAINT IF EXISTS experiments_idempotency_key_check,
    DROP CONSTRAINT IF EXISTS experiments_revision_signer_fkey,
    DROP CONSTRAINT IF EXISTS experiments_controller_agent_fkey,
    DROP CONSTRAINT IF EXISTS experiments_parent_run_fkey,
    DROP CONSTRAINT IF EXISTS experiments_kind_check,
    DROP COLUMN IF EXISTS revision_signer_id,
    DROP COLUMN IF EXISTS revision_signature,
    DROP COLUMN IF EXISTS revision_hash,
    DROP COLUMN IF EXISTS revision,
    DROP COLUMN IF EXISTS outcome_details,
    DROP COLUMN IF EXISTS outcome,
    DROP COLUMN IF EXISTS controller_agent_id,
    DROP COLUMN IF EXISTS operator_agent_ids,
    DROP COLUMN IF EXISTS conditions,
    DROP COLUMN IF EXISTS idempotency_key,
    DROP COLUMN IF EXISTS parent_run_id,
    DROP COLUMN IF EXISTS kind,
    ALTER COLUMN hypothesis_id SET NOT NULL;
COMMENT ON COLUMN public.experiments.hypothesis_id IS NULL;

COMMIT;
