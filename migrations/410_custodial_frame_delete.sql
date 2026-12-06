-- 410: deleting a `frames` row is a custodial act. The maintenance role loses
-- DELETE on `frames` (158's grant); one definer, owned by a role no login can
-- act as, deletes frames for a named live `role:platform-custodian` and
-- records the act in the platform audit trail (backlog e5afc944).
--
-- ===================================================================
-- 1. WHY
-- ===================================================================
--
-- 158 granted `epigraph_maintenance` DELETE on `frames` so that
-- `epigraph-operator delete-frames` could run on a NOSUPERUSER maintenance
-- login. Its own header states the reach: the grant is on the ROLE, so every
-- job, script and login on the maintenance DSN can delete any frame, and the
-- foreign keys' ON DELETE CASCADE then removes that frame's `mass_functions`,
-- `claim_frames`, `ds_combined_beliefs` and `ds_bayesian_divergence` rows,
-- a real claim's included. Only `delete-frames` refused and audited; a bare
-- `DELETE FROM frames` on the maintenance DSN did neither, and named no one.
--
-- Removing a frame changes what claims believe, so it belongs with the other
-- custodial acts (123): done for a registered human who holds a live
-- `role:platform-custodian` assignment, and recorded as a `platform.` row the
-- auditor role reads (`epigraph_platform_audit`).
--
-- WHY NOT A MAINTENANCE-OWNED DEFINER. A definer runs with its owner's
-- privileges, and every definer in this schema is owned by
-- `epigraph_maintenance` (247's header makes the same point). Once that role
-- loses DELETE on `frames`, a maintenance-owned definer cannot delete one
-- either. So the definer gets its own owner, as 257 does for the
-- operator-link retire verb.
--
-- ===================================================================
-- 2. WHAT THIS FILE DOES
-- ===================================================================
--
-- (a) THE OWNER ROLE `epigraph_frame_purger`: NOLOGIN, NOSUPERUSER,
--     NOBYPASSRLS, NOCREATEDB, NOCREATEROLE, NOREPLICATION, a member of
--     `epigraph_maintenance` only. The membership lets the definer use what
--     it needs and the maintenance role already holds: SELECT on `frames`,
--     INSERT on `security_events`, EXECUTE on `epigraph_role_assignment_for`,
--     and the `epigraph_definer_bypass()` arms of the row-security policies.
--     No non-superuser may act as the role. An existing role is checked with
--     257's three isolation arms (any non-superuser MEMBER of it, directly or
--     not and whatever its INHERIT / SET / ADMIN options; any ADMIN OPTION
--     holder; any non-superuser CREATEROLE role), plus its attributes and any
--     other membership, and a fault refuses the migration.
-- (b) THE DEFINER `epigraph_custodial_delete_frames(actor, frames, reason,
--     details) RETURNS integer`, owned by that role, SECURITY DEFINER on
--     172's `pg_catalog, pg_temp` path with every public name qualified.
--     EXECUTE: the maintenance role only. In order, it refuses:
--       42501  a session that is not privileged (`epigraph_bypass()`, which
--              reads `session_user`: a maintenance login or a superuser);
--       22023  a reason that is NULL, blank, or longer than 2000 characters
--              after `btrim` (194's purge definer's bound, so one `--reason`
--              serves both); a NULL, empty or NULL-holding frame list; a
--              details value that is not a JSON object;
--       CUS04  an actor with no live `role:platform-custodian` assignment at
--              `clock_timestamp()` (`epigraph_role_assignment_for`; the
--              statement's clock, as 123's custodial-act recorder uses, so an
--              assignment that ended earlier in a long transaction does not
--              count).
--     Then it deletes the listed frames, and writes ONE `security_events`
--     row, `platform.frames_deleted`, `agent_id` the actor, whose details are
--     the caller's object with these keys set by the definer, which the
--     caller cannot override: `assignment_id`, `role`, `actor`, `reason`,
--     `deleted` (the count), `deleted_frame_ids`, `recorded_by`
--     (`session_user`). It returns the count. A refusal raises, so the
--     caller's transaction rolls back with nothing deleted and no row.
-- (c) THE GRANTS. DELETE on `frames` moves from `epigraph_maintenance` to
--     the owner role. A maintenance login's direct `DELETE FROM frames` is
--     refused by the privilege check (42501). The application role's DELETE
--     on `frames` (077, held to its own groups by `frames_delete_owner` and
--     `frames_elevated_no_delete`) is not changed.
--
-- `delete-frames` keeps its plan, its refusals, its row locks and its census,
-- and replaces its own DELETE and audit row with one call of this definer,
-- naming the custodian with `--actor`.
--
-- ===================================================================
-- 3. WHAT IS NOT CLOSED
-- ===================================================================
--
--   * THE ACTOR IS NAMED BY THE CALLER. A maintenance login passes a UUID;
--     the definer checks that the UUID holds a live custodian assignment,
--     not that the person behind it made the call. Any maintenance login can
--     name any live custodian. 123 records the same limit for every
--     custodial act ("What the table cannot prove"); binding an act to a
--     confirmation is the elevation work's, not this file's. What changes is
--     that a frame delete is no longer silent: it needs a live custodian's
--     id and leaves a row the maintenance DSN cannot remove (082's
--     `security_events_no_mutate`).
--   * The definer does not repeat `delete-frames`'s dependency refusals (a
--     real claim's rows on the frame, a frame-endpoint edge). A direct call
--     cascades whatever the foreign keys cascade, as 158's bare DELETE did,
--     but only for a named custodian and with the audit row. The foreign keys
--     with no action (`factors.frame_id`, `frames.parent_frame_id`,
--     `claims.belief_frame_id`) still refuse, and 194's guard still refuses a
--     cascade onto a retracted BBA unless the purge definer ran first.
--   * Maintenance-owned functions run inside the definer as the owner role
--     (`epigraph_role_assignment_for`, the row-security helpers). A
--     maintenance login may `ALTER` a function its role owns, so it could
--     make one of them run its own code as the owner role, which holds
--     DELETE on `frames`. That is a deliberate DDL act, and it gains only
--     what 158 gave every maintenance session. 251 records the same limit
--     for its ledger owner.
--   * Superusers and the migration login can still do anything.
--   * 247's DELETE on `claim_frames` for the maintenance role is not
--     changed. It has two consumers in this repository: the un-mark of a
--     duplicate (the operator CLI and its MCP and HTTP twins), a routine
--     reversal, not a custodial act; and the `rollback` of
--     `scripts/migrate_provenance_bba.py`, which drops the seed bindings that
--     script wrote, on the maintenance DSN. A custodian gate would break the
--     first, and the second (undoing a corpus migration) is arguably closer
--     to a custodial act, so moving either is its own decision. 247's header
--     argued that the grant was no new authority while 158 stood, because the
--     role could already delete a whole frame. That argument no longer holds:
--     removing a binding row is now the role's one way to unbind a claim from
--     a frame, beside 070's UPDATE, which can only re-bind it. Whether it
--     moves behind a definer is a separate decision.
--
-- ===================================================================
-- 4. PRIVILEGE, PRECONDITIONS AND REFUSALS
-- ===================================================================
--
-- It needs `epigraph_maintenance` (55000 otherwise) and a SUPERUSER
-- migration login (42501 otherwise), checked before anything changes. A
-- database that reached 274 already meets the second (274 refuses any
-- migration login that is not a superuser).
-- 257 NOTICEs and keeps the old grants when it cannot create its role; this
-- file refuses instead, because recording 410 as applied while 158's grant
-- stands would leave exactly the defect it exists to close.
--
-- Locks: GRANT and REVOKE on `frames` (a brief catalog update) and the new
-- function. No table is scanned or rewritten.
--
-- ===================================================================
-- 5. DEPLOY AND UNDO
-- ===================================================================
--
-- Install the `delete-frames` built with 410 together with it. A binary built
-- before 410 fails closed over 410 (its DELETE is refused 42501; the
-- transaction rolls back, nothing written). A binary built with 410 over a
-- database before 410 finds no definer and fails the same way. Any other
-- script that deletes frames on the maintenance DSN is refused after 410;
-- none in this repository does.
--
-- UNDO: `docs/runbooks/410-undo.sql`.
--
-- Slot 410 was assigned by the backlog triage. Checked before claiming: no
-- migration on main carries 410, and no other migration touches `frames`'
-- grants or this function.

SET LOCAL lock_timeout = '3s';

-- ===================================================================
-- (a) PRECONDITIONS AND THE OWNER ROLE
-- ===================================================================
DO $$
DECLARE
    c_role   constant text := 'epigraph_frame_purger';
    v_role   oid;
    v_faults text[];
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        RAISE EXCEPTION '410 refuses: epigraph_maintenance does not exist; DELETE on frames '
                        'cannot move off it and the definer has no caller. Nothing was changed'
            USING ERRCODE = '55000';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                    WHERE rolname = current_user AND rolsuper) THEN
        RAISE EXCEPTION '410 refuses: the migrating login % is not a superuser (it must create '
                        'epigraph_frame_purger, grant it epigraph_maintenance and re-own the '
                        'definer to it). Nothing was changed', current_user
            USING ERRCODE = '42501';
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = c_role) THEN
        BEGIN
            CREATE ROLE epigraph_frame_purger NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB
                NOCREATEROLE NOREPLICATION;
        EXCEPTION
            -- Roles are cluster-wide: a parallel database created it first.
            WHEN duplicate_object OR unique_violation THEN NULL;
        END;
    END IF;
    SELECT r.oid INTO v_role FROM pg_catalog.pg_roles r WHERE r.rolname = c_role;

    -- An existing role is checked, not trusted (257's arms).
    SELECT pg_catalog.array_remove(ARRAY[
               CASE WHEN r.rolsuper THEN c_role || ' is SUPERUSER' END,
               CASE WHEN r.rolbypassrls THEN c_role || ' is BYPASSRLS' END,
               CASE WHEN r.rolcreaterole THEN c_role || ' is CREATEROLE' END,
               CASE WHEN r.rolcreatedb THEN c_role || ' is CREATEDB' END,
               CASE WHEN r.rolreplication THEN c_role || ' is REPLICATION' END,
               CASE WHEN r.rolcanlogin THEN c_role || ' can LOGIN' END],
           NULL)
      INTO v_faults
      FROM pg_catalog.pg_roles r WHERE r.oid = v_role;
    v_faults := v_faults || ARRAY(
        SELECT c_role || ' is a member of ' || r.rolname
          FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid = m.roleid
         WHERE m.member = v_role AND r.rolname <> 'epigraph_maintenance'
         ORDER BY 1);
    v_faults := v_faults || ARRAY(
        SELECT r.rolname || ' is a member of ' || c_role
          FROM pg_catalog.pg_roles r
         WHERE r.oid <> v_role AND NOT r.rolsuper
           AND pg_catalog.pg_has_role(r.oid, v_role, 'MEMBER')
         ORDER BY 1);
    v_faults := v_faults || ARRAY(
        SELECT r.rolname || ' holds ADMIN OPTION on ' || c_role
          FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid = m.member
         WHERE m.roleid = v_role AND m.admin_option AND NOT r.rolsuper
         ORDER BY 1);
    v_faults := v_faults || ARRAY(
        SELECT r.rolname || ' is CREATEROLE (it can grant itself ' || c_role || ')'
          FROM pg_catalog.pg_roles r
         WHERE r.rolcreaterole AND NOT r.rolsuper AND r.oid <> v_role
         ORDER BY 1);
    IF pg_catalog.cardinality(v_faults) > 0 THEN
        RAISE EXCEPTION '410 refuses: % exists but is not isolated: %. Nothing was changed',
                        c_role, v_faults
            USING ERRCODE = '55000',
                  HINT = 'Only the custodial frame delete may run as this role; remove the '
                         'attributes and grants named, then apply 410.';
    END IF;

    IF NOT pg_catalog.pg_has_role(v_role, 'epigraph_maintenance', 'USAGE') THEN
        BEGIN
            GRANT epigraph_maintenance TO epigraph_frame_purger;
        EXCEPTION
            WHEN duplicate_object OR unique_violation THEN NULL;
        END;
    END IF;
END $$;

-- ===================================================================
-- (b) THE DEFINER
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_custodial_delete_frames(
    p_actor   uuid,
    p_frames  uuid[],
    p_reason  text,
    p_details jsonb)
RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_assignment uuid;
    v_deleted    uuid[];
    v_n          integer;
BEGIN
    -- `epigraph_bypass()` reads `session_user`: the login, never this
    -- definer's owner. `epigraph_definer_bypass()` would read the owner and be
    -- true for every caller.
    IF NOT public.epigraph_bypass() THEN
        RAISE EXCEPTION 'FRD01: only a maintenance session deletes frames; nothing was changed'
            USING ERRCODE = '42501';
    END IF;
    IF p_reason IS NULL OR pg_catalog.length(pg_catalog.btrim(p_reason)) = 0
       OR pg_catalog.length(pg_catalog.btrim(p_reason)) > 2000 THEN
        RAISE EXCEPTION 'FRD02: a frame delete needs a reason of 1 to 2000 characters; nothing '
                        'was changed'
            USING ERRCODE = '22023';
    END IF;
    IF p_frames IS NULL OR pg_catalog.cardinality(p_frames) = 0
       OR pg_catalog.array_position(p_frames, NULL) IS NOT NULL THEN
        RAISE EXCEPTION 'FRD03: a frame delete needs a non-empty list of frame ids with no NULL; '
                        'nothing was changed'
            USING ERRCODE = '22023';
    END IF;
    IF p_details IS NOT NULL AND pg_catalog.jsonb_typeof(p_details) <> 'object' THEN
        RAISE EXCEPTION 'FRD04: the details of a frame delete are a JSON object; nothing was '
                        'changed'
            USING ERRCODE = '22023';
    END IF;
    v_assignment := public.epigraph_role_assignment_for(p_actor, 'role:platform-custodian',
                                                        pg_catalog.clock_timestamp());
    IF v_assignment IS NULL THEN
        RAISE EXCEPTION 'CUS04: % holds no live role:platform-custodian assignment, and deleting '
                        'a frame is a custodial act; nothing was changed', p_actor
            USING ERRCODE = 'CUS04',
                  HINT = 'Name a live custodian: epigraph-operator list-role-assignments '
                         '--role role:platform-custodian.';
    END IF;

    WITH gone AS (
        DELETE FROM public.frames f WHERE f.id = ANY (p_frames) RETURNING f.id)
    SELECT pg_catalog.count(*)::integer,
           COALESCE(pg_catalog.array_agg(g.id ORDER BY g.id), '{}'::uuid[])
      INTO v_n, v_deleted
      FROM gone g;

    INSERT INTO public.security_events (event_type, agent_id, success, details, ip_address)
    VALUES ('platform.frames_deleted', p_actor, true,
            COALESCE(p_details, '{}'::jsonb)
            || pg_catalog.jsonb_build_object(
                   'assignment_id', v_assignment,
                   'role', 'role:platform-custodian',
                   'actor', p_actor,
                   'reason', p_reason,
                   'deleted', v_n,
                   'deleted_frame_ids', pg_catalog.to_jsonb(v_deleted),
                   'recorded_by', session_user),
            pg_catalog.inet_client_addr());
    RETURN v_n;
END $$;

COMMENT ON FUNCTION public.epigraph_custodial_delete_frames(uuid, uuid[], text, jsonb) IS
    'Migration 410: delete frames for a live role:platform-custodian (the actor), with one '
    'platform.frames_deleted audit row. Runs as epigraph_frame_purger, the only role that '
    'holds DELETE on frames beside the application role. EXECUTE: epigraph_maintenance.';

-- ===================================================================
-- (c) THE OWNER, EXECUTE, AND DELETE ON frames
-- ===================================================================
DO $$
DECLARE
    c_fn constant text := 'public.epigraph_custodial_delete_frames(uuid, uuid[], text, jsonb)';
BEGIN
    EXECUTE pg_catalog.format('ALTER FUNCTION %s OWNER TO epigraph_frame_purger', c_fn);
    EXECUTE pg_catalog.format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', c_fn);
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE pg_catalog.format('REVOKE EXECUTE ON FUNCTION %s FROM epigraph_app', c_fn);
    END IF;
    EXECUTE pg_catalog.format('GRANT EXECUTE ON FUNCTION %s TO epigraph_maintenance', c_fn);
    GRANT DELETE ON public.frames TO epigraph_frame_purger;
    REVOKE DELETE ON public.frames FROM epigraph_maintenance;
END $$;
