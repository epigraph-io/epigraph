-- 475: narrowing an author node (backlog 34864fb5, PR D)
--
-- Since 405 a team or private ingest writes its authors as nodes of its own
-- group. Older author nodes are public. This file states when an `agents` row
-- may be given a group, and has the edges on it follow.
--
-- WHAT IT ADDS
-- 1. `epigraph_agent_principal_reason(agent)`: why an agent is a PRINCIPAL
--    (somebody who holds something here or has acted here), or NULL. Read by
--    the guard and by `epigraph-operator scope-authors`, so both ask one rule.
-- 2. `epigraph_agent_foreign_references(agent, group)`: how many edges and rows
--    of any other group, or of the public, name the node.
-- 3. `epigraph_agents_narrowing_guard()`, trigger `agents_narrowing_guard`:
--      AGN01 the row is a principal, whatever its key kind;
--      AGN02 something outside the new group names it, or the row is moved from
--            one group to another outside a widening act.
--    Making a group's node public passes. A move between groups passes only
--    while `epigraph.author_widening_act` is `<transaction id>:<agent id>`
--    (406's shape) AND the statement runs as the maintenance role, as inside a
--    definer it owns: any login can write the setting, so alone it permits
--    nothing. The act that moves the node re-meets what names it. The
--    guard locks the row (FOR UPDATE) before it asks, so it waits for a
--    transaction that is adding a row with a foreign key to the agent. That
--    setting switches off AGN02 for a MOVE only, never AGN01, and never the
--    count for a public node. A change of `scoped_name_key` alone passes.
--    The application role holds no UPDATE on either column (118).
-- 4. `epigraph_agent_edges_follow()`, trigger `agents_edges_follow_tenancy`:
--    406's rule for papers. The edges on the node are re-met in the same
--    statement, so an edge has the groups its two ends have now. It never makes
--    an edge public. A group can gain it (the node leaves g, or is made public:
--    an edge of g and h onto h's paper is then h's alone), and a group that is
--    in the tuple only, neither an end's nor declared, is dropped. A declared
--    edge is settled by 470's `agents_declared_edges_follow`, which fires first
--    (by name), and this one agrees with it. An edge whose other end no longer
--    exists refuses every UPDATE; as in 470 it keeps its tuple and stops
--    neither the node nor the other edges. (A public node with a public edge of
--    that kind is refused, AGN02.)
-- 5. `epigraph_paper_edges_follow()` (406) and `epigraph_workflow_edges_follow()`
--    (368) re-stated: each joined the endpoint tables itself and had no arm for
--    an author node, an experiment, a result or an analysis, so moving a paper
--    or a workflow dropped such an endpoint's group from the edge. All three
--    followers read `epigraph_node_tenancy`, so a new arm there reaches them.
--    The meet, the declared meet, 368's opt-out, the owners and the ACLs are
--    unchanged.
-- 6. Six partial indexes, so that (1) answers for a node that passes without
--    reading a whole table: `idx_mass_functions_source_agent`,
--    `idx_mass_functions_retracted_by`, `idx_claims_retired_by`,
--    `idx_claims_candidate_decided_by`, `idx_edges_candidate_decided_by` and
--    `idx_privatization_audit_actor` (its row policy is asked for each row read).
--    The rule's other columns have an index already or are on smaller tables.
--
-- WHAT COUNTS AS A PRINCIPAL. Every foreign key to `agents`, and every column
-- without one that holds the agent who acted, but for these:
--   * `agents.parent_agent_id` and `agent_identity_links.ingest_agent_id` name
--     the node, not an act of it: (2) counts them.
--   * `events.actor_id`: every public agent's own registration is one.
--   * `edges.source_id` and `edges.target_id`: (2) counts them.
--   * `mass_function_purge_grants.granted_by` and
--     `team_group_roster_grants.agent_id`: grants for one transaction, cleared
--     in it.
--   * `entity_types.registered_by`, `provenance_log.submitted_by`,
--     `provenance_log.principal_id`, `provenance_log.authorization_chain` and
--     the `client_id` columns name an OAuth client, whose agent is counted.
--   * `submit_idempotency_records.principal_id` and `workflow_runs.principal_id`:
--     380 and 425 show a row to its principal only, not to a maintenance session.
--     That principal signed in, through a client or an identity that is counted.
--   * An id inside a JSON document (an edge's properties, an event's details).
-- `author_narrowing_475.rs` fails when a foreign key to `agents` is neither read
-- by (1) nor in this list.
--
-- WHAT COUNTS AS A REFERENCE. 406's rule, in force or retracted: an edge that
-- names another group as owner or co-owner, or whose other end is public or
-- another group's. And: an edge DECLARED to another group (a held edge's tuple
-- does not show it); a live `agent_identity_links` row of the node; an agent
-- whose parent the node is, unless it is a node of the same group. A group's
-- own private edge to another public agent does not count. A public edge onto a
-- row of the new group does not count either: it is older than its endpoint's
-- tenancy, and the follow narrows it.
--
-- LIMITS
--   * No row is changed here; `scope-authors` does that, by an operator.
--   * An edge written while the narrowing is uncommitted reads the node as
--     public, as every edge write reads the committed state. `scope-authors`
--     locks `edges` against writers; another writer of these columns must too.
--   * The guard's row lock needs READ COMMITTED: under REPEATABLE READ it waits
--     and then still reads the older state. It does not wait for a row that
--     names the agent without a foreign key.
--   * Nothing refuses a membership or a client given to a node that has a group
--     already (405's state).
--   * The `agent.registered` event of a public author node keeps its name.
--
-- LOCKS. SHARE on the four indexed tables (writes wait, reads do not) for the
-- scans that build the indexes, then a brief lock on `agents`, all to COMMIT.
-- Measured on a build machine, tables in memory:
--     590,000 `claims`                  0.17 s and 0.13 s (two indexes)
--     1,200,000 `edges`                 0.12 s
--     406,000 `mass_functions`          0.15 s and 0.04 s (two indexes)
--     100,000 `privatization_audit`     0.04 s
-- A larger or uncached table takes longer by its size. What they save, on those
-- rows: the principal question takes 4 ms for a node that passes and about 2 s
-- without them, and `scope-authors --apply` held `edges` against writers for
-- 0.6 s for 10 nodes (2.4 s for 100), and 45 s for 10 without.
-- The locks are taken one table after another, so a transaction that writes two of
-- the four tables meanwhile can deadlock with this file (40P01): PostgreSQL rolls
-- one of the two back, the writer or this file. So run it at a quiet moment, or
-- build the indexes first, by hand and outside a transaction, one at a time, with
-- the definitions of section 0 and CREATE INDEX CONCURRENTLY. This file then
-- takes no lock on the four tables; it refuses an index that is INVALID.
--
-- DEPLOY ORDER: none against the binaries.
-- UNDO: `docs/runbooks/475-undo.sql`, before 470's, 406's, 405's and 368's.
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE r record; v_src text;
BEGIN
    FOR r IN SELECT * FROM (VALUES
        ('public.epigraph_paper_edges_follow()',
         ARRAY['6f2f9aa5b0997857eeeb1c38f9c357df', '7d9f1f46d9c1fb11ab25d11624d349ea']),
        ('public.epigraph_workflow_edges_follow()',
         ARRAY['464606f1a5c70c667be59d108f0d5182', 'f10e201ffbc66c8196a7b1383d26c701'])) AS x(sig, md5s)
    LOOP
        SELECT p.prosrc INTO v_src
          FROM pg_catalog.pg_proc p
         WHERE p.oid = pg_catalog.to_regprocedure(r.sig);
        IF v_src IS NULL OR pg_catalog.md5(v_src) <> ALL (r.md5s) THEN
            RAISE EXCEPTION '475: % is absent or its body is not the one this migration was '
                            'written over; nothing was changed', r.sig
                USING ERRCODE = '55000';
        END IF;
    END LOOP;
END $$;

-- ===================================================================
-- 0. THE INDEXES
-- ===================================================================
DO $$
DECLARE r record;
BEGIN
    FOR r IN SELECT * FROM (VALUES
        ('idx_mass_functions_source_agent', 'mass_functions', 'source_agent_id'),
        ('idx_mass_functions_retracted_by', 'mass_functions', 'retracted_by'),
        ('idx_claims_retired_by', 'claims', 'retired_by'),
        ('idx_claims_candidate_decided_by', 'claims', 'candidate_decided_by'),
        ('idx_edges_candidate_decided_by', 'edges', 'candidate_decided_by'),
        ('idx_privatization_audit_actor', 'privatization_audit', 'actor_agent_id')) AS x(name, tbl, col)
    LOOP
        IF EXISTS (SELECT 1 FROM pg_catalog.pg_index i
                    WHERE i.indexrelid = pg_catalog.to_regclass('public.' || r.name)
                      AND NOT (i.indisvalid AND NOT i.indisunique
                               AND i.indrelid = pg_catalog.to_regclass('public.' || r.tbl)
                               AND pg_catalog.pg_get_indexdef(i.indexrelid) LIKE
                                   pg_catalog.format('%% USING btree (%s) WHERE (%s IS NOT NULL)',
                                                     r.col, r.col)))
        THEN
            RAISE EXCEPTION '475: % exists but is INVALID (a failed CREATE INDEX CONCURRENTLY) '
                            'or is another index; nothing was changed', r.name
                USING ERRCODE = '55000',
                      HINT = pg_catalog.format('DROP INDEX CONCURRENTLY public.%s, then re-run.',
                                               r.name);
        END IF;
    END LOOP;
END $$;
-- Created only where absent: CREATE INDEX takes its table lock before it looks at
-- IF NOT EXISTS, so a set built beforehand must not reach the statement.
DO $$
BEGIN
    IF pg_catalog.to_regclass('public.idx_mass_functions_source_agent') IS NULL THEN
        CREATE INDEX idx_mass_functions_source_agent
            ON public.mass_functions USING btree (source_agent_id) WHERE source_agent_id IS NOT NULL;
    END IF;
    IF pg_catalog.to_regclass('public.idx_mass_functions_retracted_by') IS NULL THEN
        CREATE INDEX idx_mass_functions_retracted_by
            ON public.mass_functions USING btree (retracted_by) WHERE retracted_by IS NOT NULL;
    END IF;
    IF pg_catalog.to_regclass('public.idx_claims_retired_by') IS NULL THEN
        CREATE INDEX idx_claims_retired_by
            ON public.claims USING btree (retired_by) WHERE retired_by IS NOT NULL;
    END IF;
    IF pg_catalog.to_regclass('public.idx_claims_candidate_decided_by') IS NULL THEN
        CREATE INDEX idx_claims_candidate_decided_by
            ON public.claims USING btree (candidate_decided_by) WHERE candidate_decided_by IS NOT NULL;
    END IF;
    IF pg_catalog.to_regclass('public.idx_edges_candidate_decided_by') IS NULL THEN
        CREATE INDEX idx_edges_candidate_decided_by
            ON public.edges USING btree (candidate_decided_by) WHERE candidate_decided_by IS NOT NULL;
    END IF;
    IF pg_catalog.to_regclass('public.idx_privatization_audit_actor') IS NULL THEN
        CREATE INDEX idx_privatization_audit_actor
            ON public.privatization_audit USING btree (actor_agent_id) WHERE actor_agent_id IS NOT NULL;
    END IF;
END $$;

-- ===================================================================
-- 1. WHO IS A PRINCIPAL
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
        WHEN EXISTS (SELECT 1 FROM public.source_artifacts x WHERE x.agent_id = p_agent)
            THEN 'the owner of a source artifact'
        WHEN EXISTS (SELECT 1 FROM public.tasks x WHERE x.assigned_agent = p_agent)
            THEN 'the agent a task is assigned to'
        WHEN EXISTS (SELECT 1 FROM public.webhook_subscriptions x WHERE x.agent_id = p_agent)
            THEN 'the owner of a webhook subscription'
        ELSE NULL
    END;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_agent_principal_reason(uuid) FROM PUBLIC;
COMMENT ON FUNCTION public.epigraph_agent_principal_reason(uuid) IS
    'Migration 475: why an agent is a principal (what it holds or has done), or NULL for a plain '
    'author node. Read by agents_narrowing_guard and epigraph-operator scope-authors.';

-- ===================================================================
-- 2. WHAT NAMES THE NODE FROM OUTSIDE A GROUP
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_agent_foreign_references(p_agent uuid, p_owner uuid)
RETURNS bigint
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_edges bigint; v_links bigint; v_children bigint;
BEGIN
    IF NOT public.epigraph_definer_bypass() THEN
        RAISE EXCEPTION 'epigraph tenancy: the reference count requires a maintenance-role '
                        'owner; refusing to run RLS-filtered'
              USING ERRCODE = '42501';
    END IF;
    SELECT count(*) INTO v_edges
      FROM (SELECT e.visibility AS ev,
                   ARRAY[e.owner_group_id, e.co_owner_group_id, e.declared_owner_group_id,
                         e.declared_co_owner_group_id] AS named,
                   CASE WHEN e.source_type = 'agent' AND e.source_id = p_agent
                        THEN e.target_id ELSE e.source_id END AS other_id,
                   CASE WHEN e.source_type = 'agent' AND e.source_id = p_agent
                        THEN e.target_type ELSE e.source_type END AS other_type
              FROM public.edges e
             WHERE (e.source_type = 'agent' AND e.source_id = p_agent)
                OR (e.target_type = 'agent' AND e.target_id = p_agent)) i
      CROSS JOIN LATERAL (
          SELECT n.g, n.v
            FROM public.epigraph_node_tenancy(i.other_id, i.other_type) n LIMIT 1) o
     WHERE EXISTS (SELECT 1 FROM unnest(i.named) x(g)
                    WHERE x.g IS NOT NULL AND x.g <> p_owner
                      AND x.g NOT IN ('00000000-0000-0000-0000-000000000000'::uuid,
                                      '00000000-0000-0000-0000-00000000dead'::uuid))
        OR (o.v = 'group' AND o.g IS DISTINCT FROM p_owner)
        OR (o.v = 'public' AND (i.ev = 'public' OR i.other_type <> 'agent'));
    SELECT count(*) INTO v_links
      FROM public.agent_identity_links l
     WHERE l.ingest_agent_id = p_agent AND l.revoked_at IS NULL;
    SELECT count(*) INTO v_children
      FROM public.agents a
     WHERE a.parent_agent_id = p_agent AND a.scope_group_id IS DISTINCT FROM p_owner;
    RETURN v_edges + v_links + v_children;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_agent_foreign_references(uuid, uuid) FROM PUBLIC;
COMMENT ON FUNCTION public.epigraph_agent_foreign_references(uuid, uuid) IS
    'Migration 475: how many edges and rows of any group but p_owner, or of the public, name the '
    'agent. Read by agents_narrowing_guard and epigraph-operator scope-authors.';

-- ===================================================================
-- 3. THE NARROWING GUARD
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_agents_narrowing_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_reason text; v_refs bigint;
BEGIN
    -- The key alone changed, or the row ends public.
    IF NEW.scope_group_id IS NOT DISTINCT FROM OLD.scope_group_id
       OR NEW.scope_group_id IS NULL THEN
        RETURN NEW;
    END IF;
    -- A row that names the agent by a foreign key holds KEY SHARE on it until it
    -- commits: wait for it, and the next statement reads it.
    PERFORM 1 FROM public.agents a WHERE a.id = NEW.id FOR UPDATE;
    v_reason := public.epigraph_agent_principal_reason(NEW.id);
    IF v_reason IS NOT NULL THEN
        RAISE EXCEPTION 'AGN01: agent % is a principal (%), not a plain author node; only an '
                        'author node is given to a group; nothing was changed', NEW.id, v_reason
            USING ERRCODE = '42501';
    END IF;
    IF OLD.scope_group_id IS NOT NULL THEN
        IF COALESCE(pg_catalog.current_setting('epigraph.author_widening_act', true)
                        = pg_catalog.pg_current_xact_id()::text || ':' || NEW.id::text,
                    false)
           AND pg_catalog.pg_has_role(current_user, 'epigraph_maintenance', 'MEMBER') THEN
            RETURN NEW;
        END IF;
        RAISE EXCEPTION 'AGN02: author node % is another group''s; it moves to a group only '
                        'with the act that shares its work; nothing was changed', NEW.id
            USING ERRCODE = '42501';
    END IF;
    v_refs := public.epigraph_agent_foreign_references(NEW.id, NEW.scope_group_id);
    IF v_refs > 0 THEN
        RAISE EXCEPTION 'AGN02: author node % is named by % edge(s) or row(s) outside group %; '
                        'a node is narrowed only while nothing outside its new group names it; '
                        'nothing was changed', NEW.id, v_refs, NEW.scope_group_id
            USING ERRCODE = '42501',
                  HINT = 'Leave the node public, or re-tenant what names it first.';
    END IF;
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_agents_narrowing_guard() FROM PUBLIC;

DROP TRIGGER IF EXISTS agents_narrowing_guard ON public.agents;
CREATE TRIGGER agents_narrowing_guard
    BEFORE UPDATE OF scope_group_id, scoped_name_key ON public.agents
    FOR EACH ROW
    WHEN (OLD.scope_group_id IS DISTINCT FROM NEW.scope_group_id
          OR OLD.scoped_name_key IS DISTINCT FROM NEW.scoped_name_key)
    EXECUTE FUNCTION public.epigraph_agents_narrowing_guard();

-- ===================================================================
-- 4. THE EDGES FOLLOW A RE-TENANTED AUTHOR NODE
-- ===================================================================
-- Named outside the `%_inherit_tenancy` pattern, as 406's: that pattern's
-- count is a locked decision (D1), so the boot check does not cover it.
CREATE OR REPLACE FUNCTION public.epigraph_agent_edges_follow()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_edge uuid;
BEGIN
    IF NOT public.epigraph_definer_bypass() THEN
        RAISE EXCEPTION 'epigraph tenancy: an author node''s edge re-meet requires a '
                        'maintenance-role owner; refusing to run RLS-filtered'
              USING ERRCODE = '42501';
    END IF;
    -- One edge at a time, as 470's: see point 4 of the header.
    FOR v_edge IN
        SELECT x.id FROM public.edges x
         WHERE x.source_id = NEW.id AND x.source_type = 'agent'
        UNION
        SELECT x.id FROM public.edges x
         WHERE x.target_id = NEW.id AND x.target_type = 'agent'
         ORDER BY 1
    LOOP
        BEGIN
            UPDATE public.edges e
               SET owner_group_id    = m.g,
                   visibility        = m.v,
                   co_owner_group_id = m.co
              FROM (
                SELECT mm.id, d.g, mm.v, d.co
                  FROM (
                SELECT DISTINCT e2.id, e2.dg, e2.dco,
                       CASE WHEN s.v = 'public' AND t.v = 'public'
                                 THEN '00000000-0000-0000-0000-000000000000'::uuid
                            WHEN s.v = 'public' THEN t.g
                            WHEN t.v = 'public' THEN s.g
                            ELSE s.g END AS g,
                       CASE WHEN s.v = 'public' AND t.v = 'public'
                                 THEN 'public'::character varying(16)
                            ELSE 'group'::character varying(16) END AS v,
                       CASE WHEN s.v = 'group' AND t.v = 'group' AND s.g <> t.g
                                 THEN t.g
                            ELSE NULL END AS co
                  FROM (SELECT x.id, x.source_id, x.source_type, x.target_id, x.target_type,
                               x.declared_owner_group_id AS dg, x.declared_co_owner_group_id AS dco
                          FROM public.edges x
                         WHERE x.id = v_edge) e2
                  -- LIMIT 1: each function is estimated at 1000 rows (470, section A).
                  CROSS JOIN LATERAL (
                    SELECT n.g, n.v
                      FROM public.epigraph_node_tenancy(e2.source_id, e2.source_type) n LIMIT 1) s
                  CROSS JOIN LATERAL (
                    SELECT n.g, n.v
                      FROM public.epigraph_node_tenancy(e2.target_id, e2.target_type) n LIMIT 1) t
                  ) mm
                  CROSS JOIN LATERAL (
                    SELECT k.g, k.co
                      FROM public.epigraph_edge_declared_meet(mm.dg, mm.dco, mm.v, mm.g, mm.co) k
                     LIMIT 1) d
              ) m
             WHERE e.id = m.id
               AND m.g IS NOT NULL
               AND m.v = 'group'
               AND (e.owner_group_id, e.visibility, e.co_owner_group_id)
                   IS DISTINCT FROM (m.g, m.v, m.co);
        EXCEPTION WHEN foreign_key_violation THEN
            NULL;
        END;
    END LOOP;
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_agent_edges_follow() FROM PUBLIC;

DROP TRIGGER IF EXISTS agents_edges_follow_tenancy ON public.agents;
CREATE TRIGGER agents_edges_follow_tenancy
    AFTER UPDATE OF scope_group_id ON public.agents
    FOR EACH ROW
    WHEN (OLD.scope_group_id IS DISTINCT FROM NEW.scope_group_id)
    EXECUTE FUNCTION public.epigraph_agent_edges_follow();

-- ===================================================================
-- 5. 406's AND 368's FOLLOWERS READ THE ORACLE
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_paper_edges_follow()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT public.epigraph_definer_bypass() THEN
        RAISE EXCEPTION 'epigraph tenancy: a paper''s edge re-meet requires a '
                        'maintenance-role owner; refusing to run RLS-filtered'
              USING ERRCODE = '42501';
    END IF;
    UPDATE public.edges e
       SET owner_group_id    = m.g,
           visibility        = m.v,
           co_owner_group_id = m.co
      FROM (
        SELECT mm.id, d.g, mm.v, d.co
          FROM (
        SELECT DISTINCT e2.id, e2.dg, e2.dco,
               CASE WHEN s.v = 'public' AND t.v = 'public'
                         THEN '00000000-0000-0000-0000-000000000000'::uuid
                    WHEN s.v = 'public' THEN t.g
                    WHEN t.v = 'public' THEN s.g
                    ELSE s.g END AS g,
               CASE WHEN s.v = 'public' AND t.v = 'public'
                         THEN 'public'::character varying(16)
                    ELSE 'group'::character varying(16) END AS v,
               CASE WHEN s.v = 'group' AND t.v = 'group' AND s.g <> t.g
                         THEN t.g
                    ELSE NULL END AS co
          FROM (SELECT x.id, x.source_id, x.source_type, x.target_id, x.target_type,
                       x.declared_owner_group_id AS dg, x.declared_co_owner_group_id AS dco
                  FROM public.edges x
                 WHERE x.source_id = NEW.id AND x.source_type = 'paper'
                UNION
                SELECT x.id, x.source_id, x.source_type, x.target_id, x.target_type,
                       x.declared_owner_group_id AS dg, x.declared_co_owner_group_id AS dco
                  FROM public.edges x
                 WHERE x.target_id = NEW.id AND x.target_type = 'paper') e2
          -- LIMIT 1: each function is estimated at 1000 rows (470, section A).
          CROSS JOIN LATERAL (
            SELECT n.g, n.v
              FROM public.epigraph_node_tenancy(e2.source_id, e2.source_type) n LIMIT 1) s
          CROSS JOIN LATERAL (
            SELECT n.g, n.v
              FROM public.epigraph_node_tenancy(e2.target_id, e2.target_type) n LIMIT 1) t
          ) mm
          CROSS JOIN LATERAL (
            SELECT k.g, k.co
              FROM public.epigraph_edge_declared_meet(mm.dg, mm.dco, mm.v, mm.g, mm.co) k
             LIMIT 1) d
      ) m
     WHERE e.id = m.id
       AND m.g IS NOT NULL
       AND m.v = 'group'
       AND (e.owner_group_id, e.visibility, e.co_owner_group_id)
           IS DISTINCT FROM (m.g, m.v, m.co);
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_paper_edges_follow() FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.epigraph_workflow_edges_follow()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT public.epigraph_definer_bypass() THEN
        RAISE EXCEPTION 'epigraph tenancy: a workflow''s edge re-meet requires a '
                        'maintenance-role owner; refusing to run RLS-filtered'
              USING ERRCODE = '42501';
    END IF;
    -- 368, section 1, item 2: a privileged SESSION that re-meets the row's
    -- edges itself, on this very transaction, says so (`reown-workflows`).
    IF public.epigraph_bypass()
       AND pg_catalog.current_setting('epigraph.workflow_edges_remeet_xact', true)
           = pg_catalog.pg_current_xact_id()::text THEN
        RETURN NULL;
    END IF;
    UPDATE public.edges e
       SET owner_group_id    = m.g,
           visibility        = m.v,
           co_owner_group_id = m.co
      FROM (
        SELECT mm.id, d.g, mm.v, d.co
          FROM (
        SELECT DISTINCT e2.id, e2.dg, e2.dco,
               CASE WHEN s.v = 'public' AND t.v = 'public'
                         THEN '00000000-0000-0000-0000-000000000000'::uuid
                    WHEN s.v = 'public' THEN t.g
                    WHEN t.v = 'public' THEN s.g
                    ELSE s.g END AS g,
               CASE WHEN s.v = 'public' AND t.v = 'public'
                         THEN 'public'::character varying(16)
                    ELSE 'group'::character varying(16) END AS v,
               CASE WHEN s.v = 'group' AND t.v = 'group' AND s.g <> t.g
                         THEN t.g
                    ELSE NULL END AS co
          FROM (SELECT x.id, x.source_id, x.source_type, x.target_id, x.target_type,
                       x.declared_owner_group_id AS dg, x.declared_co_owner_group_id AS dco
                  FROM public.edges x
                 WHERE x.source_id = NEW.id AND x.source_type = 'workflow'
                UNION
                SELECT x.id, x.source_id, x.source_type, x.target_id, x.target_type,
                       x.declared_owner_group_id AS dg, x.declared_co_owner_group_id AS dco
                  FROM public.edges x
                 WHERE x.target_id = NEW.id AND x.target_type = 'workflow') e2
          -- LIMIT 1: each function is estimated at 1000 rows (470, section A).
          CROSS JOIN LATERAL (
            SELECT n.g, n.v
              FROM public.epigraph_node_tenancy(e2.source_id, e2.source_type) n LIMIT 1) s
          CROSS JOIN LATERAL (
            SELECT n.g, n.v
              FROM public.epigraph_node_tenancy(e2.target_id, e2.target_type) n LIMIT 1) t
          ) mm
          CROSS JOIN LATERAL (
            SELECT k.g, k.co
              FROM public.epigraph_edge_declared_meet(mm.dg, mm.dco, mm.v, mm.g, mm.co) k
             LIMIT 1) d
      ) m
     WHERE e.id = m.id
       AND m.g IS NOT NULL
       AND m.v = 'group'
       AND (e.owner_group_id, e.visibility, e.co_owner_group_id)
           IS DISTINCT FROM (m.g, m.v, m.co);
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_workflow_edges_follow() FROM PUBLIC;

-- ===================================================================
-- 6. OWNERSHIP AND ACL of the definers (guarded on the roles, as 406's; the
--    guard is an invoker and stays the migrator's, as 406's does)
-- ===================================================================
DO $$
DECLARE f text;
BEGIN
    FOREACH f IN ARRAY ARRAY[
        'epigraph_agent_principal_reason(uuid)',
        'epigraph_agent_foreign_references(uuid, uuid)',
        'epigraph_agent_edges_follow()'] LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
            EXECUTE 'ALTER FUNCTION public.' || f || ' OWNER TO epigraph_maintenance';
        END IF;
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
            EXECUTE 'REVOKE EXECUTE ON FUNCTION public.' || f || ' FROM epigraph_app';
        END IF;
    END LOOP;
END $$;
