-- 392: an operated agent inherits its live human operator's writer grant in
-- a team for EVIDENCE, LABEL and EDGE writes on claims that team already
-- owns (backlog bc68d4f8, an operator decision). Share and publicize
-- are NOT inherited (242's `refused_not_human` is unchanged).
--
-- ===================================================================
-- 1. WHY
-- ===================================================================
--
-- An operated agent (an agent identity with a live `operator_links` row to a
-- registered human operator, 107/122) reads the teams its human reads (234)
-- and may CREATE a claim in a team its human writes (206/209, D-V3, one team
-- per write through `epigraph_writable_teams` and the Rust
-- `Viewer::with_team_write_grant`). Nothing let it add evidence, a label or
-- an edge to a claim such a team ALREADY owns: `update_with_evidence`,
-- `update_labels` and `link_epistemic` were refused `not_writer` on every
-- team claim its human writes or administers, unless the agent held a writer
-- row of its own there. After an identity rotation the new identity holds
-- none, so a fleet that re-observes team claims lost every such write.
--
-- WHERE THE DECISION IS. Those writes are not decided by a definer door:
-- `evidence`, `edges`, `mass_functions`, `claim_frames`,
-- `ds_combined_beliefs` and `ds_bayesian_divergence` rows, and an UPDATE of a
-- claim's labels or belief, are admitted by 077's row security
-- (`owner_group_id = ANY (epigraph_writable_groups())`, the session's stamped
-- write set). The claims path's writer scope
-- (`epigraph_require_writer_scope`, 122 .. 370) is called only by the claims
-- trigger, which fires on `agent_id`, `supersedes` and `is_current`, never on
-- a label or belief UPDATE (370 section 3 says the same). So the arm is
-- placed in row security, as PERMISSIVE policies next to 077's, and no
-- function body is restated (no md5 precondition is needed).
--
-- ===================================================================
-- 2. THE ARM: `epigraph_session_operator_teams()`
-- ===================================================================
--
-- SECURITY DEFINER, owned by `epigraph_maintenance`, on `pg_catalog,
-- pg_temp`, no argument: it answers only for the session principal
-- (`epigraph_principal_id()`, 236's binding), so no session can ask about
-- another agent. It returns the TEAM groups (kind 'team' or 'community',
-- status 'active') in which ALL of these hold at the statement's state:
--
--   * the principal has a LIVE (not retired) `operator_links` row, read
--     directly. Not `epigraph_human_of`: that falls through to 149's
--     author-binding allowance, which opens no operator arm (346);
--   * the principal is not itself a registered human operator, and its
--     operator IS one (`epigraph_is_human_operator`: a registration revoked
--     since stops the grant at once, as in 234);
--   * `epigraph_operator_writes_group(operator, group)`: the operator holds
--     an unrevoked DIRECT writer or admin membership. A group the operator
--     reaches only through a role binding is not followed (234's reasoning:
--     the binding's own `agent_mode` decides its agents);
--   * the transaction is READ COMMITTED. Under REPEATABLE READ or
--     SERIALIZABLE the lookups read the transaction's first snapshot, so a
--     membership revoked or a link retired (and committed) since would still
--     read as live; the level, not the old snapshot, decides (256's and
--     361's rule). Otherwise: an empty set.
--
-- The policies call it as an initplan (`(SELECT ...)`), so it is evaluated
-- once per statement, not per row; under READ COMMITTED each statement takes
-- a fresh snapshot, so a revoke committed between two statements of one
-- transaction refuses the second.
--
-- The written rows record the ACTING AGENT, not its operator: a BBA's
-- `source_agent_id`, an evidence row's or an edge's `signer_id` are what the
-- writing session supplies, as for any other writer; the operator link that
-- admitted the write is the live `operator_links` row (and its `OPERATED_BY`
-- edge). The arm is keyed on the agent's OWN link, so an identity rotated to a
-- new agent inherits as soon as the new identity is linked, and the old one
-- stops when its link is retired.
--
-- ===================================================================
-- 3. THE POLICIES (PERMISSIVE, `TO epigraph_app`)
-- ===================================================================
--
--   evidence                FOR INSERT
--   edges                   FOR INSERT
--   mass_functions          FOR INSERT
--   ds_bayesian_divergence  FOR INSERT
--   claim_frames            FOR INSERT, FOR UPDATE   (the DS path upserts)
--   ds_combined_beliefs     FOR INSERT, FOR UPDATE   (the DS path upserts)
--   claims                  FOR UPDATE  (labels and belief only, section 4)
--
-- each `owner_group_id = ANY ((SELECT epigraph_session_operator_teams()))`.
-- The row's group is the one the BEFORE triggers wrote (an evidence row and
-- the derived rows inherit their claim's group, 070/074; an edge takes its
-- endpoint meet, 070/120), i.e. a team claim's group.
--
-- NOT granted: a claim INSERT (the create path stays 206's one-team grant),
-- any DELETE (115/120's RESTRICTIVE delete policies ask the stamp only), an
-- edge UPDATE (117's RESTRICTIVE `edges_update_owner`), an evidence or BBA
-- UPDATE. `TO epigraph_app`, not PUBLIC: a maintenance session or a
-- maintenance-owned definer frame passes 077 by `epigraph_bypass()` /
-- `epigraph_definer_bypass()` and never pays the call.
--
-- ===================================================================
-- 4. LABELS AND BELIEF, NOT EVERY COLUMN: `claims_operator_team_columns`
-- ===================================================================
--
-- A permissive UPDATE policy cannot see OLD. So an AFTER UPDATE row trigger,
-- `epigraph_operator_team_claim_guard()` (SECURITY INVOKER: it must see the
-- role the statement runs as, 370's row-door shape), checks a statement issued
-- as the APPLICATION role on a claim whose group is NOT in the session's
-- stamped write set (so only this arm admitted it): any changed column other
-- than `labels`, `updated_at`, `truth_value` and the belief columns the DS
-- path writes (`belief`, `plausibility`, `mass_on_empty`, `mass_on_missing`,
-- `open_world_mass`, `pignistic_prob`, `beta_alpha`, `beta_beta`,
-- `belief_frame_id`) is refused `OPW01` (SQLSTATE 42501), naming the claim and
-- the columns, never the operator or the group. The truth and belief columns
-- are what attaching evidence moves (`update_with_evidence` writes them in
-- the same transaction); content, properties, trace, visibility, lineage and
-- the rest stay a writer's own.
--
-- ===================================================================
-- 5. WHAT IS UNCHANGED
-- ===================================================================
--
-- * Share and publicize: definer bodies that refuse an operated agent outright
--   (242, `refused_not_human`); they read no policy, and none is changed.
-- * 370's declared scopes: its AFTER row doors (evidence_write, edge_write,
--   label_write) charge the statement's principal whatever policy admitted
--   the row, so once `agent_scope_arming` is armed an arm-admitted write still
--   needs a live declared row in the team. Disarmed (as installed), no change.
-- * Reads: no SELECT policy is added (234 already reads the team).
--
-- ===================================================================
-- 6. DEPLOY, OPERATOR STEPS AND UNDO
-- ===================================================================
--
-- No binary change: the tools already let the database decide and map its
-- refusal. Apply whenever. After deploy, any interim direct writer rows that
-- were added for operated identities as a bridge can be revoked.
--
-- UNDO: `docs/runbooks/392-undo.sql` drops the nine policies, the trigger and
-- the two functions. **Applied to throwaway databases only, NOT to any
-- deployed database.**
SET LOCAL lock_timeout = '3s';

-- ===================================================================
-- THE ARM (section 2)
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_session_operator_teams()
RETURNS uuid[]
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT COALESCE((
        SELECT pg_catalog.array_agg(DISTINCT m.group_id)
          FROM public.operator_links l
          JOIN public.group_memberships m ON m.agent_id = l.operator_id
          JOIN public.groups g ON g.id = m.group_id
         WHERE l.agent_id = public.epigraph_principal_id()
           AND NOT l.retired
           AND l.operator_id IS DISTINCT FROM l.agent_id
           AND m.revoked_at IS NULL
           AND m.role IN ('writer', 'admin')
           AND g.kind IN ('team', 'community')
           AND g.status = 'active'
           AND pg_catalog.current_setting('transaction_isolation') = 'read committed'
           AND public.epigraph_is_human_operator(l.operator_id)
           AND NOT public.epigraph_is_human_operator(l.agent_id)
           AND public.epigraph_operator_writes_group(l.operator_id, m.group_id)),
        ARRAY[]::uuid[])
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_session_operator_teams() FROM PUBLIC;

-- ===================================================================
-- THE CLAIMS COLUMN GUARD (section 4). INVOKER on purpose.
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_operator_team_claim_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_changed text;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname = 'epigraph_app') THEN
        RETURN NULL;
    END IF;
    -- Only a statement issued as the application role: a maintenance-owned
    -- definer frame runs as its owner, and a superuser or maintenance session
    -- is the admin path.
    IF NOT pg_catalog.pg_has_role(current_user, 'epigraph_app', 'USAGE')
       OR EXISTS (SELECT 1 FROM pg_catalog.pg_roles r
                   WHERE r.rolname = current_user AND r.rolsuper) THEN
        RETURN NULL;
    END IF;
    -- The stamp's own write set admitted it: a writer's update, unchanged.
    IF NEW.owner_group_id = ANY (public.epigraph_writable_groups()) THEN
        RETURN NULL;
    END IF;
    SELECT pg_catalog.string_agg(n.key, ', ' ORDER BY n.key) INTO v_changed
      FROM pg_catalog.jsonb_each(pg_catalog.to_jsonb(NEW)) n
      JOIN pg_catalog.jsonb_each(pg_catalog.to_jsonb(OLD)) o ON o.key = n.key
     WHERE n.value IS DISTINCT FROM o.value
       AND n.key NOT IN ('labels', 'updated_at', 'truth_value', 'belief', 'plausibility',
                         'mass_on_empty', 'mass_on_missing', 'open_world_mass',
                         'pignistic_prob', 'beta_alpha', 'beta_beta', 'belief_frame_id');
    IF v_changed IS NULL THEN
        RETURN NULL;
    END IF;
    RAISE EXCEPTION 'OPW01: claim % is written through its operator''s team grant, which '
                    'admits labels and belief only; % changed; nothing was written', NEW.id,
                    v_changed
        USING ERRCODE = '42501',
              HINT = 'Only a writer of the claim''s group changes its other columns.';
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_operator_team_claim_guard() FROM PUBLIC;

DROP TRIGGER IF EXISTS claims_operator_team_columns ON public.claims;
CREATE TRIGGER claims_operator_team_columns
    AFTER UPDATE ON public.claims
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_operator_team_claim_guard();

-- ===================================================================
-- OWNERSHIP, GRANTS AND THE POLICIES (section 3), role-guarded as every
-- such block since 060 is.
-- ===================================================================
DO $$
DECLARE
    v_arm constant text :=
        'owner_group_id = ANY ((SELECT public.epigraph_session_operator_teams())::uuid[])';
    t text;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_session_operator_teams() '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_operator_team_claim_guard() '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 392 functions '
                     'stay owned by the migrating role.';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        RAISE NOTICE 'epigraph tenancy: role epigraph_app absent; no 392 policy is created '
                     '(no application session to admit).';
        RETURN;
    END IF;
    EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_session_operator_teams() '
            'TO epigraph_app';
    EXECUTE 'REVOKE EXECUTE ON FUNCTION public.epigraph_operator_team_claim_guard() '
            'FROM epigraph_app';

    FOREACH t IN ARRAY ARRAY['evidence', 'edges', 'mass_functions', 'ds_bayesian_divergence',
                             'claim_frames', 'ds_combined_beliefs'] LOOP
        EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I', t || '_operator_team_insert', t);
        EXECUTE format('CREATE POLICY %I ON public.%I FOR INSERT TO epigraph_app '
                       'WITH CHECK (%s)', t || '_operator_team_insert', t, v_arm);
    END LOOP;
    FOREACH t IN ARRAY ARRAY['claims', 'claim_frames', 'ds_combined_beliefs'] LOOP
        EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I', t || '_operator_team_update', t);
        EXECUTE format('CREATE POLICY %I ON public.%I FOR UPDATE TO epigraph_app '
                       'USING (%s) WITH CHECK (%s)', t || '_operator_team_update', t, v_arm,
                       v_arm);
    END LOOP;
END $$;
