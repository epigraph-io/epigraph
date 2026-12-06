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
-- 2. THE ARM: `epigraph_session_operator_teams(p_classes text[])`
-- ===================================================================
--
-- SECURITY DEFINER, owned by `epigraph_maintenance`, on `pg_catalog,
-- pg_temp`, no agent argument: it answers only for the session principal
-- (`epigraph_principal_id()`, 236's binding), so no session can ask about
-- another agent. `p_classes` names 370 scope classes (section 5); it narrows
-- the answer only while `agent_scope_arming` is armed. It returns the TEAM
-- groups (kind 'team' or 'community', status 'active') in which ALL of these
-- hold at the statement's state:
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
--     361's rule). Otherwise: an empty set;
--   * when `p_classes` is not NULL and 370's `agent_scope_arming` is ARMED:
--     the principal holds a live declared `agent_scopes` row in the group
--     whose class is one of `p_classes` (370's own liveness test: unrevoked,
--     `valid_from <= clock_timestamp() < valid_to`). Disarmed, or `p_classes`
--     NULL: no scope is asked (section 5 says which policy passes which).
--
-- The policies call it as an initplan (`(SELECT ...)`), so it is evaluated
-- once per statement, not per row; under READ COMMITTED each statement takes
-- a fresh snapshot, so a revoke committed between two statements of one
-- transaction refuses the second.
--
-- ATTRIBUTION. A BBA the arm admits is filed by the ACTING AGENT: the
-- `mass_functions` arms check `source_agent_id = epigraph_principal_id()`
-- (077's writer policy does not; a writer can file a BBA under any id). Two
-- BBAs the write paths file, for EVERY writer, are attributed by convention
-- to someone else, and the arm admits exactly those two shapes:
--   * the claim author's truth-value seed (`ds_auto`, the first evidence on a
--     claim with no BBA; the authored scalar is the author's opinion):
--     `combination_method = 'truth_value_seed'`, no evidence row, no slot,
--     no perspective, `source_agent_id` = the claim's `agent_id`;
--   * an epistemic edge's factor BBA (`edge_factor`, `link_epistemic`; "the
--     source's author asserts source SUPPORTS target"): `combination_method =
--     'edge_factor'`, the edge's slot, no evidence row, on the edge's target,
--     `source_agent_id` = the edge's source claim's `agent_id`.
-- Anything else filed under another id (the operator's included) is
-- refused. An UPDATE through the arm must leave the row the agent's own
-- (`WITH CHECK`), and 077's `USING` lets an UPDATE reach any row the session
-- READS, so a row trigger, `mass_functions_operator_team_source` (section 4),
-- refuses `OPW03` an arm-only UPDATE that changes a BBA's `source_agent_id`:
-- the agent cannot take over another source's BBA by re-filing it under its
-- own id.
--
-- The operator link that admitted the write is the live `operator_links` row
-- (and its `OPERATED_BY` edge). The arm is keyed on the agent's OWN link, so
-- an identity rotated to a new agent inherits as soon as the new identity is
-- linked, and the old one stops when its link is retired.
--
-- ===================================================================
-- 3. THE POLICIES (PERMISSIVE, `TO epigraph_app`)
-- ===================================================================
--
--   evidence                FOR INSERT              classes NULL (370's door)
--   edges                   FOR INSERT              classes NULL (370's door)
--   mass_functions          FOR INSERT, FOR UPDATE  an edge slot: edge_write;
--                                                   any other: evidence_write;
--                                                   attribution bound (sec. 2)
--   ds_bayesian_divergence  FOR INSERT              evidence_write|edge_write
--   claim_frames            FOR INSERT, FOR UPDATE  evidence_write|edge_write
--   ds_combined_beliefs     FOR INSERT, FOR UPDATE  evidence_write|edge_write
--   claims                  FOR UPDATE              classes NULL (section 4)
--
-- each `owner_group_id = ANY ((SELECT epigraph_session_operator_teams(..)))`.
-- The derived rows (frames, combined beliefs, divergence) take EITHER class:
-- attaching evidence and linking an epistemic edge both recompute them.
-- The row's group is the one the BEFORE triggers wrote (an evidence row and
-- the derived rows inherit their claim's group, 070/074; an edge takes its
-- endpoint meet, 070/120), i.e. a team claim's group.
--
-- NOT granted: a claim INSERT (the create path stays 206's one-team grant),
-- any DELETE (115/120's RESTRICTIVE delete policies ask the stamp only), an
-- edge UPDATE (117's RESTRICTIVE `edges_update_owner`), an evidence UPDATE,
-- an UPDATE of another source's BBA. `TO epigraph_app`, not PUBLIC: a
-- maintenance session or a maintenance-owned definer frame passes 077 by
-- `epigraph_bypass()` / `epigraph_definer_bypass()` and never pays the call.
--
-- ===================================================================
-- 4. LABELS AND BELIEF, NOT EVERY COLUMN: `claims_operator_team_columns`
-- ===================================================================
--
-- A permissive UPDATE policy cannot see OLD. So an AFTER UPDATE row trigger,
-- `epigraph_operator_team_claim_guard()` (SECURITY INVOKER: it must see the
-- role the statement runs as, 370's row-door shape), checks a statement issued
-- as the APPLICATION role on a claim whose group is NOT in the session's
-- stamped write set but IS one of the operator's teams this arm reaches (so
-- this arm admitted it; a claim outside those teams was admitted by another
-- policy, such as a deployed legacy `*_privacy` one, and is left to it): any
-- changed column other
-- than `labels`, `updated_at`, `truth_value` and the belief columns the DS
-- path writes (`belief`, `plausibility`, `mass_on_empty`, `mass_on_missing`,
-- `open_world_mass`, `pignistic_prob`, `beta_alpha`, `beta_beta`,
-- `belief_frame_id`, `classification`: the fold's verdict label) is refused
-- `OPW01` (SQLSTATE 42501), naming the claim and the columns, never the
-- operator or the group. The truth and belief columns
-- are what attaching evidence moves (`update_with_evidence` writes them in
-- the same transaction); content, properties, trace, visibility, lineage and
-- the rest stay a writer's own. While 370's scopes are armed, a change of the
-- truth or belief columns admitted only by this arm also needs a live declared
-- `evidence_write` or `edge_write` scope in the claim's group (the inputs that
-- move them), else it is refused `OPW02` (42501). 370's own door already
-- charges a label change `label_write`.
--
-- `mass_functions_operator_team_source` (AFTER UPDATE, `WHEN` the source
-- changes, so it costs nothing on any other UPDATE;
-- `epigraph_operator_team_bba_guard()`, INVOKER for the same reason): an
-- application-role UPDATE of a BBA whose group is NOT in the stamped write set
-- that changes `source_agent_id` is refused `OPW03` (42501). A team writer's
-- own UPDATE is unchanged.
--
-- ===================================================================
-- 5. WHAT IS UNCHANGED
-- ===================================================================
--
-- * Share and publicize: definer bodies that refuse an operated agent outright
--   (242, `refused_not_human`); they read no policy, and none is changed.
-- * 370's declared scopes narrow the whole arm once `agent_scope_arming` is
--   armed. Its AFTER row doors (evidence_write, edge_write, label_write)
--   charge the statement's principal whatever policy admitted the row, so the
--   evidence, edge and label arms pass NULL classes and leave the refusal
--   (AGS01) to them. 370 has no door on the DS rows or on a claim's truth and
--   belief columns, so 392 narrows those itself: the DS policies pass their
--   classes to the definer (section 3), and the claims guard refuses an
--   undeclared belief change `OPW02` (section 4). A team writer's own writes
--   are unchanged. Disarmed (as installed), no scope is asked.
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
-- UNDO: `docs/runbooks/392-undo.sql` drops the ten policies, the two
-- triggers and the three functions. **Applied to throwaway databases only,
-- NOT to any deployed database.**
SET LOCAL lock_timeout = '3s';

-- ===================================================================
-- THE ARM (section 2)
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_session_operator_teams(p_classes text[])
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
           AND public.epigraph_operator_writes_group(l.operator_id, m.group_id)
           -- 370's declared scopes, while armed (section 2).
           AND (p_classes IS NULL
                OR NOT COALESCE((SELECT a.armed FROM public.agent_scope_arming a
                                  WHERE a.singleton), false)
                OR EXISTS (SELECT 1 FROM public.agent_scopes s
                            WHERE s.agent_id = l.agent_id AND s.group_id = m.group_id
                              AND s.action_class = ANY (p_classes)
                              AND s.revoked_at IS NULL
                              AND s.valid_from <= pg_catalog.clock_timestamp()
                              AND (s.valid_to IS NULL
                                   OR pg_catalog.clock_timestamp() < s.valid_to)))),
        ARRAY[]::uuid[])
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_session_operator_teams(text[]) FROM PUBLIC;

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
    -- A claim outside every team the arm reaches was not admitted by it (a
    -- policy this file does not own did, e.g. a deployed legacy `*_privacy`
    -- policy): not this guard's. The NULL-classes call ignores 370's scopes,
    -- so it covers every group any arm of this file can admit.
    IF NOT (NEW.owner_group_id = ANY (public.epigraph_session_operator_teams(NULL::text[]))) THEN
        RETURN NULL;
    END IF;
    -- 370's scopes, while armed: a truth or belief change of a claim this arm
    -- covers needs a declared evidence_write or edge_write scope (section 4).
    -- Disarmed, or a claim outside the operator's teams: not this guard's.
    IF (NEW.truth_value, NEW.belief, NEW.plausibility, NEW.mass_on_empty, NEW.mass_on_missing,
        NEW.open_world_mass, NEW.pignistic_prob, NEW.beta_alpha, NEW.beta_beta,
        NEW.belief_frame_id, NEW.classification)
       IS DISTINCT FROM
       (OLD.truth_value, OLD.belief, OLD.plausibility, OLD.mass_on_empty, OLD.mass_on_missing,
        OLD.open_world_mass, OLD.pignistic_prob, OLD.beta_alpha, OLD.beta_beta,
        OLD.belief_frame_id, OLD.classification)
       AND COALESCE((SELECT a.armed FROM public.agent_scope_arming a WHERE a.singleton),
                    false)
       AND NEW.owner_group_id = ANY (public.epigraph_session_operator_teams(NULL::text[]))
       AND NOT (NEW.owner_group_id = ANY (public.epigraph_session_operator_teams(
                    ARRAY['evidence_write', 'edge_write']))) THEN
        RAISE EXCEPTION 'OPW02: claim %''s truth or belief is written through its operator''s '
                        'team grant, and with agent scopes armed that needs a live declared '
                        'evidence_write or edge_write scope in the claim''s group; nothing was '
                        'written', NEW.id
            USING ERRCODE = '42501',
                  HINT = 'A maintenance session declares a scope with '
                         'epigraph_agent_scope_grant.';
    END IF;
    SELECT pg_catalog.string_agg(n.key, ', ' ORDER BY n.key) INTO v_changed
      FROM pg_catalog.jsonb_each(pg_catalog.to_jsonb(NEW)) n
      JOIN pg_catalog.jsonb_each(pg_catalog.to_jsonb(OLD)) o ON o.key = n.key
     WHERE n.value IS DISTINCT FROM o.value
       AND n.key NOT IN ('labels', 'updated_at', 'truth_value', 'belief', 'plausibility',
                         'mass_on_empty', 'mass_on_missing', 'open_world_mass',
                         'pignistic_prob', 'beta_alpha', 'beta_beta', 'belief_frame_id',
                         'classification');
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
-- THE BBA SOURCE GUARD (section 4). INVOKER on purpose.
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_operator_team_bba_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname = 'epigraph_app') THEN
        RETURN NULL;
    END IF;
    IF NOT pg_catalog.pg_has_role(current_user, 'epigraph_app', 'USAGE')
       OR EXISTS (SELECT 1 FROM pg_catalog.pg_roles r
                   WHERE r.rolname = current_user AND r.rolsuper) THEN
        RETURN NULL;
    END IF;
    IF NEW.owner_group_id = ANY (public.epigraph_writable_groups()) THEN
        RETURN NULL;
    END IF;
    RAISE EXCEPTION 'OPW03: BBA % is written through its operator''s team grant, which '
                    're-files only the acting agent''s own BBAs; its source changed; nothing '
                    'was written', NEW.id
        USING ERRCODE = '42501',
              HINT = 'File a BBA of your own instead.';
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_operator_team_bba_guard() FROM PUBLIC;

DROP TRIGGER IF EXISTS mass_functions_operator_team_source ON public.mass_functions;
CREATE TRIGGER mass_functions_operator_team_source
    AFTER UPDATE ON public.mass_functions
    FOR EACH ROW WHEN (OLD.source_agent_id IS DISTINCT FROM NEW.source_agent_id)
    EXECUTE FUNCTION public.epigraph_operator_team_bba_guard();

-- ===================================================================
-- OWNERSHIP, GRANTS AND THE POLICIES (section 3), role-guarded as every
-- such block since 060 is.
-- ===================================================================
DO $$
DECLARE
    -- The arm with no class (370's own doors charge these rows).
    v_arm constant text :=
        'owner_group_id = ANY ((SELECT public.epigraph_session_operator_teams('
        'NULL::text[]))::uuid[])';
    -- The derived DS rows: either input class (section 3).
    v_arm_ds constant text :=
        'owner_group_id = ANY ((SELECT public.epigraph_session_operator_teams('
        'ARRAY[''evidence_write'', ''edge_write'']))::uuid[])';
    -- A BBA: charged as the input it carries (section 3).
    v_arm_bba constant text :=
        '((slot_kind = ''edge'' AND owner_group_id = ANY ((SELECT '
        'public.epigraph_session_operator_teams(ARRAY[''edge_write'']))::uuid[])) '
        'OR (slot_kind IS DISTINCT FROM ''edge'' AND owner_group_id = ANY ((SELECT '
        'public.epigraph_session_operator_teams(ARRAY[''evidence_write'']))::uuid[])))';
    -- Filed by the acting agent (section 2).
    v_own_bba constant text :=
        'source_agent_id = (SELECT public.epigraph_principal_id())';
    -- ... or the claim author's truth-value seed, exactly that shape.
    v_author_seed constant text :=
        '(combination_method = ''truth_value_seed'' AND evidence_id IS NULL '
        'AND slot_kind IS NULL AND perspective_id IS NULL '
        'AND source_agent_id = (SELECT c.agent_id FROM public.claims c '
        'WHERE c.id = mass_functions.claim_id))';
    -- ... or an epistemic edge's factor BBA under its source claim's author.
    v_edge_factor constant text :=
        '(combination_method = ''edge_factor'' AND evidence_id IS NULL '
        'AND slot_kind = ''edge'' AND source_agent_id = (SELECT c.agent_id '
        'FROM public.edges e JOIN public.claims c ON c.id = e.source_id '
        'WHERE e.id = mass_functions.slot_id AND e.target_id = mass_functions.claim_id))';
    t text;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_session_operator_teams(text[]) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_operator_team_claim_guard() '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_operator_team_bba_guard() '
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
    EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_session_operator_teams(text[]) '
            'TO epigraph_app';
    EXECUTE 'REVOKE EXECUTE ON FUNCTION public.epigraph_operator_team_claim_guard() '
            'FROM epigraph_app';
    EXECUTE 'REVOKE EXECUTE ON FUNCTION public.epigraph_operator_team_bba_guard() '
            'FROM epigraph_app';

    FOREACH t IN ARRAY ARRAY['evidence', 'edges'] LOOP
        EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I', t || '_operator_team_insert', t);
        EXECUTE format('CREATE POLICY %I ON public.%I FOR INSERT TO epigraph_app '
                       'WITH CHECK (%s)', t || '_operator_team_insert', t, v_arm);
    END LOOP;
    FOREACH t IN ARRAY ARRAY['ds_bayesian_divergence', 'claim_frames', 'ds_combined_beliefs'] LOOP
        EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I', t || '_operator_team_insert', t);
        EXECUTE format('CREATE POLICY %I ON public.%I FOR INSERT TO epigraph_app '
                       'WITH CHECK (%s)', t || '_operator_team_insert', t, v_arm_ds);
    END LOOP;
    FOREACH t IN ARRAY ARRAY['claim_frames', 'ds_combined_beliefs'] LOOP
        EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I', t || '_operator_team_update', t);
        EXECUTE format('CREATE POLICY %I ON public.%I FOR UPDATE TO epigraph_app '
                       'USING (%s) WITH CHECK (%s)', t || '_operator_team_update', t,
                       v_arm_ds, v_arm_ds);
    END LOOP;

    DROP POLICY IF EXISTS mass_functions_operator_team_insert ON public.mass_functions;
    EXECUTE format('CREATE POLICY mass_functions_operator_team_insert ON public.mass_functions '
                   'FOR INSERT TO epigraph_app WITH CHECK (%s AND (%s OR %s OR %s))',
                   v_arm_bba, v_own_bba, v_author_seed, v_edge_factor);
    -- A re-file at the agent's own key (the DS path upserts): the row stays
    -- its own (WITH CHECK); taking over another source's row is the source
    -- guard's (OPW03).
    DROP POLICY IF EXISTS mass_functions_operator_team_update ON public.mass_functions;
    EXECUTE format('CREATE POLICY mass_functions_operator_team_update ON public.mass_functions '
                   'FOR UPDATE TO epigraph_app USING (%s AND %s) WITH CHECK (%s AND %s)',
                   v_arm_bba, v_own_bba, v_arm_bba, v_own_bba);

    DROP POLICY IF EXISTS claims_operator_team_update ON public.claims;
    EXECUTE format('CREATE POLICY claims_operator_team_update ON public.claims '
                   'FOR UPDATE TO epigraph_app USING (%s) WITH CHECK (%s)', v_arm, v_arm);
END $$;
