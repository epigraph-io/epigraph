-- 398: retire a claim as RETRACTED, pointing at its retraction, with a typed
-- retirement record on `claims` (backlog 5f0c974a; the first act of the
-- typed-retirement work, K18).
--
-- ===================================================================
-- 1. WHY
-- ===================================================================
--
-- A claim that a later claim RETRACTS had no supported retirement. The
-- supersede act always writes new content and a `supersedes` link (and
-- `supersedes` means a revision only), and the dedup act records `supersedes`
-- plus a `same_as` identity edge, so neither says "retracted by". The claim
-- stayed current and kept propagating belief through its outgoing edges.
--
-- The retraction act (`ClaimRepository::retract_act_conn`, the MCP tool
-- `retract_claim` and `POST /api/v1/claims/{id}/retract`) retires the claim
-- with no new content and no `supersedes`, writes a `retracted_by` edge to the
-- named CURRENT claim, and records the retirement on the row itself. Its
-- administrative cascade (cause `retraction`) invalidates the edge-keyed BBAs
-- the retired claim's outgoing edges froze onto current claims and re-derives
-- their holders, as the supersede cascade does for the edges that stay on a
-- superseded claim.
--
-- ===================================================================
-- 2. WHAT IT DOES (one transaction)
-- ===================================================================
--
--   (0) PRECONDITION: `epigraph_record_cascade_deferral` is 267's body (md5
--       of `prosrc`); refused 55000 otherwise, nothing changed.
--   (1) THE TYPED RECORD: four nullable columns on `claims`, no default (a
--       metadata-only ADD COLUMN), named as the typed-retirement design names
--       them so its later work adopts them rather than adding twins:
--         retired_kind  which relation the retirement asserts;
--         retired_into  the claim it points at (for a retraction: the
--                       retracting claim);
--         retired_at    when (the database's clock);
--         retired_by    who (the database's word on an application session).
--       ADD COLUMN IF NOT EXISTS, and each CHECK added only when absent, so a
--       sibling migration of the same work that adds a column first does not
--       make this one fail. No foreign key on `retired_into`: an ON DELETE
--       action would have to be chosen for a pointer whose target a hard
--       delete may remove, and the `retracted_by` edge already goes with
--       either endpoint (`claims_cascade_edges`).
--       Two CHECKs, NOT VALID (every existing row has NULLs, so there is
--       nothing to validate and no reason to scan the table under the lock;
--       a NOT VALID CHECK is still enforced on every INSERT and UPDATE):
--         claims_retired_kind_known      the kind vocabulary: the design's
--                                        revision / replaced / identity /
--                                        withdrawal / merge, plus retraction;
--         claims_retraction_record_shape a retraction names a claim other
--                                        than itself, a time and an actor, and
--                                        the row is not current.
--       Only the retraction act writes the columns today; the other acts keep
--       their existing records (`supersedes`, the identity edge) until the
--       typed-retirement work types them.
--   (2) THE GUARD, `epigraph_claims_retirement_record_guard()` (SECURITY
--       INVOKER, BEFORE INSERT and BEFORE UPDATE OF the four columns, each
--       with a WHEN that skips a row that does not touch them). On a
--       non-privileged session:
--         * who and when are the database's: a row given a kind gets
--           `retired_by` = the session principal (the CALLER on the MCP
--           server's `claims:admin` borrow, as 389 binds it) and
--           `retired_at = now()`, whatever the statement supplied; a row with
--           no kind gets neither;
--         * `retired_into` names only a PUBLIC claim or one the session
--           writes (FA04, 42501, as 117's `supersedes` guard): otherwise the
--           retired row would publish a private claim's id to every reader of
--           the retired one.
--       A privileged session (the maintenance role, a custodial act) supplies
--       its own values, as 117's guard relieves it.
--   (3) THE DEFERRAL DEFINER: 267's `epigraph_record_cascade_deferral`,
--       re-stated with one more cause, `retraction` (a subject and an
--       object, no sources). Its CX03 check reads the TYPED RECORD, never the
--       edge: the subject is not current, `retired_kind = 'retraction'`,
--       `retired_into` = the object, and the session writes the subject (or
--       is privileged). Every other arm is 267's, byte for byte.
--
-- ===================================================================
-- 3. DEPLOY ORDER AND UNDO
-- ===================================================================
--
-- Migrate BEFORE deploying a binary that carries `retract_claim`: on an older
-- database the act's UPDATE names columns that do not exist (42703) and
-- nothing commits. An older binary on 398 never writes the columns, and the
-- re-stated definer answers every older cause as 267 did.
--
-- UNDO: `docs/runbooks/398-undo.sql` (restores 267's definer body, drops the
-- guard, its triggers, the CHECKs and the columns; roll the binary back
-- first, and note that it DISCARDS every retraction record).
-- **Applied to throwaway databases only, NOT to any deployed database.**

SET LOCAL lock_timeout = '3s';

-- -------------------------------------------------------------------
-- (0) PRECONDITION
-- -------------------------------------------------------------------
DO $$
DECLARE
    v_defer text;
BEGIN
    SELECT md5(p.prosrc) INTO v_defer FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure(
         'public.epigraph_record_cascade_deferral(text, uuid, uuid, uuid, uuid[], jsonb, text)');
    IF v_defer IS DISTINCT FROM 'ec943302627b18b1bf680997cf435ae9' THEN
        RAISE EXCEPTION '398: epigraph_record_cascade_deferral is not the body 398 re-states '
                        '(267''s, md5 ec943302627b18b1bf680997cf435ae9); found md5 %. Another '
                        'migration re-bodied it; nothing was changed', COALESCE(v_defer, '(absent)')
            USING ERRCODE = '55000',
                  HINT = 'Apply a reconciling migration that re-states the function with both '
                         'deltas instead of this one.';
    END IF;
END $$;

-- -------------------------------------------------------------------
-- (1) THE TYPED RECORD
-- -------------------------------------------------------------------
ALTER TABLE public.claims
    ADD COLUMN IF NOT EXISTS retired_kind text NULL,
    ADD COLUMN IF NOT EXISTS retired_into uuid NULL,
    ADD COLUMN IF NOT EXISTS retired_at timestamptz NULL,
    ADD COLUMN IF NOT EXISTS retired_by uuid NULL;

COMMENT ON COLUMN public.claims.retired_kind IS
    'Which relation this claim''s retirement asserts (typed retirement record): '
    'retraction (retired as retracted by retired_into; migration 398). The design''s '
    'revision / replaced / identity / withdrawal / merge are admitted for its later acts. '
    'NULL on a current claim and on every retirement not yet typed.';
COMMENT ON COLUMN public.claims.retired_into IS
    'The claim the retirement points at (for a retraction: the retracting claim). A '
    'public claim or one the retiring session writes (migration 398''s guard, FA04).';
COMMENT ON COLUMN public.claims.retired_at IS
    'When the claim was retired; the database''s clock on an application session '
    '(migration 398).';
COMMENT ON COLUMN public.claims.retired_by IS
    'The agent that retired the claim; the session principal on an application session '
    '(the caller on a claims:admin borrow), whatever the statement supplied (migration 398).';

DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
                    WHERE conrelid = 'public.claims'::regclass
                      AND conname = 'claims_retired_kind_known') THEN
        ALTER TABLE public.claims ADD CONSTRAINT claims_retired_kind_known
            CHECK (retired_kind IS NULL
                   OR retired_kind IN ('revision', 'replaced', 'identity', 'withdrawal',
                                       'merge', 'retraction')) NOT VALID;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
                    WHERE conrelid = 'public.claims'::regclass
                      AND conname = 'claims_retraction_record_shape') THEN
        ALTER TABLE public.claims ADD CONSTRAINT claims_retraction_record_shape
            CHECK (retired_kind IS DISTINCT FROM 'retraction'
                   OR (retired_into IS NOT NULL AND retired_into <> id
                       AND retired_at IS NOT NULL AND retired_by IS NOT NULL
                       AND NOT COALESCE(is_current, true))) NOT VALID;
    END IF;
END $$;

-- -------------------------------------------------------------------
-- (2) THE GUARD
-- -------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.epigraph_claims_retirement_record_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    v_actor uuid;
BEGIN
    IF public.epigraph_session_is_privileged_writer() THEN
        RETURN NEW;
    END IF;
    -- Who and when are the database's word. The borrow's caller, read as
    -- 389's claims trigger reads it: only on a stamped session.
    IF NEW.retired_kind IS NULL THEN
        NEW.retired_by := NULL;
        NEW.retired_at := NULL;
    ELSE
        v_actor := public.epigraph_principal_id();
        IF v_actor IS NOT NULL THEN
            v_actor := COALESCE(
                NULLIF(current_setting('epigraph.borrow_actor_id', true), '')::uuid, v_actor);
        END IF;
        NEW.retired_by := v_actor;
        NEW.retired_at := now();
    END IF;
    -- Read as the invoker: a claim the session cannot read is refused like a
    -- private one, and the message names nothing the session could not see.
    IF NEW.retired_into IS NOT NULL
       AND (TG_OP = 'INSERT' OR NEW.retired_into IS DISTINCT FROM OLD.retired_into)
       AND NOT EXISTS (SELECT 1 FROM public.claims k
                        WHERE k.id = NEW.retired_into
                          AND (k.visibility::text = 'public'
                               OR public.epigraph_session_writes_node(k.id, 'claim'))) THEN
        RAISE EXCEPTION 'FA04: claim % may not name % as the claim it was retired into: it is '
            'not public and this session cannot write it; nothing was written',
            NEW.id, NEW.retired_into
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS claims_retirement_record_guard_insert ON public.claims;
CREATE TRIGGER claims_retirement_record_guard_insert
    BEFORE INSERT ON public.claims
    FOR EACH ROW
    WHEN (NEW.retired_kind IS NOT NULL OR NEW.retired_into IS NOT NULL
          OR NEW.retired_at IS NOT NULL OR NEW.retired_by IS NOT NULL)
    EXECUTE FUNCTION public.epigraph_claims_retirement_record_guard();

DROP TRIGGER IF EXISTS claims_retirement_record_guard_update ON public.claims;
CREATE TRIGGER claims_retirement_record_guard_update
    BEFORE UPDATE OF retired_kind, retired_into, retired_at, retired_by ON public.claims
    FOR EACH ROW
    WHEN (OLD.retired_kind IS DISTINCT FROM NEW.retired_kind
          OR OLD.retired_into IS DISTINCT FROM NEW.retired_into
          OR OLD.retired_at IS DISTINCT FROM NEW.retired_at
          OR OLD.retired_by IS DISTINCT FROM NEW.retired_by)
    EXECUTE FUNCTION public.epigraph_claims_retirement_record_guard();

-- -------------------------------------------------------------------
-- (3) THE DEFERRAL DEFINER: 267's body plus the `retraction` cause
-- -------------------------------------------------------------------
-- epigraph_record_cascade_deferral: 267's body; delta = the `retraction`
-- cause (its CX01 shape and its CX03 arm, marked 398).
CREATE OR REPLACE FUNCTION public.epigraph_record_cascade_deferral(p_cause text, p_agent_id uuid, p_subject uuid, p_object uuid, p_sources uuid[], p_oauth jsonb, p_reason text)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'pg_temp'
AS $function$
DECLARE
    -- session_user, not current_user: inside this frame current_user is the
    -- owner (epigraph_maintenance).
    v_priv boolean := public.epigraph_bypass()
        OR COALESCE((SELECT r.rolsuper OR r.rolbypassrls FROM pg_catalog.pg_roles r
                      WHERE r.rolname = session_user), false);
    v_principal uuid := public.epigraph_principal_id();
    v_sources uuid[] := COALESCE(p_sources, ARRAY[]::uuid[]);
    v_agent uuid;
    v_ok boolean;
    v_oauth jsonb;
    v_status text;
    v_trigger jsonb;
    v_id uuid := gen_random_uuid();
BEGIN
    IF p_cause IS NULL OR p_cause NOT IN ('supersede', 'dedup', 'consolidate', 'match_retire',
                                          'edge_retract', 'retraction') THEN
        RAISE EXCEPTION 'CX01: unknown cascade cause %; no deferral was recorded', p_cause
            USING ERRCODE = '22023';
    END IF;
    IF p_subject IS NULL
       OR (p_cause IN ('supersede', 'dedup', 'retraction')) <> (p_object IS NOT NULL)
       OR (p_cause = 'edge_retract'
           AND (p_object IS NOT NULL OR cardinality(v_sources) > 0))
       OR (p_cause <> 'edge_retract'
           AND (p_cause = 'consolidate') <> (cardinality(v_sources) > 0)) THEN
        RAISE EXCEPTION 'CX01: a % deferral names a subject%; no deferral was recorded', p_cause,
            CASE p_cause WHEN 'supersede' THEN ' and an object, and no sources'
                         WHEN 'dedup' THEN ' and an object, and no sources'
                         WHEN 'retraction' THEN ' and an object, and no sources'
                         WHEN 'consolidate' THEN ' and its sources, and no object'
                         WHEN 'edge_retract' THEN
                             ', and no object or sources (the database derives them)'
                         ELSE ', and no object or sources' END
            USING ERRCODE = '22023';
    END IF;

    IF v_priv THEN
        v_agent := COALESCE(p_agent_id, v_principal);
    ELSIF v_principal IS NULL OR p_agent_id IS DISTINCT FROM v_principal THEN
        RAISE EXCEPTION 'CX02: a deferral is attributed to the session principal, and this '
            'session''s principal (%) is not the one named (%); no deferral was recorded',
            v_principal, p_agent_id
            USING ERRCODE = '42501';
    ELSE
        v_agent := v_principal;
    END IF;

    IF p_cause = 'supersede' THEN
        v_ok := EXISTS (SELECT 1 FROM public.claims o JOIN public.claims n ON n.id = p_object
                         WHERE o.id = p_subject AND NOT COALESCE(o.is_current, true)
                           AND n.supersedes = o.id)
            AND (v_priv OR (public.epigraph_session_writes_node(p_subject, 'claim')
                            AND public.epigraph_session_writes_node(p_object, 'claim')));
    ELSIF p_cause = 'dedup' THEN
        v_ok := EXISTS (SELECT 1 FROM public.claims d
                         WHERE d.id = p_subject AND d.supersedes = p_object
                           AND NOT COALESCE(d.is_current, true))
            AND (v_priv OR (public.epigraph_session_writes_node(p_subject, 'claim')
                            AND EXISTS (SELECT 1 FROM public.claims k
                                         WHERE k.id = p_object
                                           AND (k.visibility::text = 'public'
                                                OR public.epigraph_session_writes_node(k.id, 'claim')))));
    ELSIF p_cause = 'consolidate' THEN
        v_ok := (SELECT count(DISTINCT s) FROM unnest(v_sources) s) = cardinality(v_sources)
            AND (SELECT count(*) FROM public.claims s
                  WHERE s.id = ANY (v_sources) AND s.supersedes = p_subject
                    AND NOT COALESCE(s.is_current, true)) = cardinality(v_sources)
            AND (v_priv OR NOT EXISTS (
                    SELECT 1 FROM unnest(v_sources) s
                     WHERE NOT public.epigraph_session_writes_node(s, 'claim')));
    ELSIF p_cause = 'edge_retract' THEN
        -- The edge is out of force (a retract, or a row the act closed before
        -- deleting it: `withdraw_edge_bbas_conn` sets `valid_to = now()` first),
        -- so no deferral names an edge in force.
        v_ok := EXISTS (SELECT 1 FROM public.edges e
                         WHERE e.id = p_subject
                           AND e.valid_to <= now()
                           AND (v_priv
                                OR e.owner_group_id = ANY (public.epigraph_writable_groups())
                                OR e.co_owner_group_id = ANY (public.epigraph_writable_groups())))
            -- 267: the edge carries a BBA keyed on its slot (any writer's,
            -- retracted or live; this frame reads past row security).
            AND EXISTS (SELECT 1 FROM public.mass_functions m
                         WHERE m.slot_kind = 'edge' AND m.slot_id = p_subject);
        -- The sources are STATE, never the caller's word: the claims of the
        -- session's OWN BBA rows keyed on the edge (the rows the act deletes
        -- right after this call). A caller naming another writer's claims
        -- would otherwise make the privileged replay rewrite or clear their
        -- belief caches.
        IF COALESCE(v_ok, false) THEN
            v_sources := ARRAY(SELECT DISTINCT m.claim_id FROM public.mass_functions m
                                WHERE m.slot_kind = 'edge' AND m.slot_id = p_subject
                                  AND m.owner_group_id
                                      = ANY (public.epigraph_writable_groups())
                                ORDER BY m.claim_id);
        END IF;
    ELSIF p_cause = 'retraction' THEN
        -- 398: the TYPED RECORD, never the `retracted_by` edge (any writer of
        -- the claim may write an edge): the subject is retired as a
        -- retraction pointing at the object, and the session writes it.
        v_ok := EXISTS (SELECT 1 FROM public.claims r
                         WHERE r.id = p_subject AND NOT COALESCE(r.is_current, true)
                           AND r.retired_kind = 'retraction'
                           AND r.retired_into = p_object)
            AND (v_priv OR public.epigraph_session_writes_node(p_subject, 'claim'));
    ELSE
        SELECT mc.status INTO v_status FROM public.match_candidates mc WHERE mc.id = p_subject;
        v_ok := v_status IS NOT NULL;
    END IF;
    IF NOT COALESCE(v_ok, false) THEN
        RAISE EXCEPTION 'CX03: the % act on % is not recorded as one this session made; a '
            'deferral names only a committed act of its own session; no deferral was recorded',
            p_cause, p_subject
            USING ERRCODE = '42501';
    END IF;

    IF p_oauth IS NULL OR jsonb_typeof(p_oauth) = 'null' THEN
        v_oauth := 'null'::jsonb;
    ELSIF jsonb_typeof(p_oauth) <> 'object'
          OR EXISTS (SELECT 1 FROM jsonb_object_keys(p_oauth) k
                      WHERE k NOT IN ('client_id', 'owner_id', 'agent_id')) THEN
        RAISE EXCEPTION 'CX01: the OAuth principal must be an object of client_id, owner_id and '
            'agent_id; no deferral was recorded'
            USING ERRCODE = '22023';
    ELSE
        v_oauth := jsonb_build_object('client_id', (p_oauth->>'client_id')::uuid,
                                      'owner_id',  (p_oauth->>'owner_id')::uuid,
                                      'agent_id',  (p_oauth->>'agent_id')::uuid);
    END IF;

    v_trigger := jsonb_build_object('agent_id', v_agent, 'oauth', v_oauth,
                                    'subject_id', p_subject, 'object_id', p_object);
    IF p_cause = 'consolidate'
       OR (p_cause = 'edge_retract' AND cardinality(v_sources) > 0) THEN
        v_trigger := v_trigger || jsonb_build_object('sources', to_jsonb(v_sources));
    ELSIF p_cause = 'match_retire' THEN
        v_trigger := v_trigger || jsonb_build_object('candidate_status', v_status);
    END IF;
    INSERT INTO public.security_events (id, event_type, agent_id, success, details)
    VALUES (v_id, 'cascade.deferred', v_agent, false,
            jsonb_build_object('cause', p_cause, 'trigger', v_trigger, 'migration', 117,
                               'reason', p_reason, 'session_user', session_user::text,
                               'recorded_by', 'epigraph_record_cascade_deferral'));
    RETURN v_id;
END $function$;
REVOKE EXECUTE ON FUNCTION public.epigraph_record_cascade_deferral(
    text, uuid, uuid, uuid, uuid[], jsonb, text) FROM PUBLIC;

-- Ownership, guarded as every such block since 060 is. CREATE OR REPLACE keeps
-- the owner and ACL; the owner is re-asserted literally. The function stays
-- registered at 117.
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_record_cascade_deferral('
                'text, uuid, uuid, uuid, uuid[], jsonb, text) OWNER TO epigraph_maintenance';
    END IF;
END $$;
