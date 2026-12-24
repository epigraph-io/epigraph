-- ===================================================================
-- 472: an `analyses` row carries the tenancy of the claims it concludes on,
-- under FORCEd row security (backlog 75d6dd3c, NRS T1).
-- ===================================================================
--
-- `analyses` (001) holds the write-up of how a conclusion was reached: the
-- method, the constraints, the stated scope limitations and the inputs. It had
-- no tenancy columns and no row security, `epigraph_node_tenancy` met an
-- `analysis` edge endpoint as ('public', world), and 421 stamped the ledger
-- rows about an analysis public.
--
-- ===================================================================
-- 1. THE RULE
-- ===================================================================
--
-- Operator ruling 2026-12-22 ("readers of the conclusion"): whoever can read
-- the claim an analysis concludes on can read the analysis, even when it drew
-- on evidence of another group. The inputs therefore decide nothing here.
--
-- `analyses.concluded_claim_ids` names the claims, and the row's pair is
-- derived from them (`epigraph_analysis_conclusion_tenancy`):
--
--   every conclusion public          public, owned by the writer's own group
--   group conclusions of one group   that group's (public ones beside them do
--                                    not widen it)
--   group conclusions of several     the personal group of the analysis's
--   groups                           agent: one owner column cannot say
--                                    "members of both"
--   no conclusion named              group-visible to the writer's own group
--   a named claim no longer exists   as several groups: the personal group of
--                                    the analysis's agent. The claim may have
--                                    been private to any group, so the row is
--                                    never public and goes to no other group
--
-- "The writer's own group" is `epigraph_writer_group()` (114) and, for a
-- session without a principal, the personal group of the analysis's agent.
--
-- WHY A COLUMN AND NOT THE `concludes` EDGES: the edges are written after the
-- row, and later ones can be written by whoever may write an edge. A pair
-- derived from the edges would let a later `concludes` edge onto a public claim
-- publish an analysis, or a supersession that moves the edge change who reads
-- it. The column is stated by the writer of the row and never changes for the
-- application. An analysis stays with the claim VERSION it concluded on.
--
-- ===================================================================
-- 2. WHAT THIS FILE DOES
-- ===================================================================
--
--   1. `concluded_claim_ids uuid[]` (NOT NULL, default empty), and
--      `owner_group_id` / `visibility` in 062's tier-A shape (NOT NULL, no
--      default, the same three constraints).
--   2. The backfill: the conclusions are the claims of the row's `concludes`
--      edges and of its `provides_evidence` ones, which the experiment command
--      wrote in their place before it shared the route's code; the pair follows
--      by section 1's rule. Counts are reported.
--   3. `analyses_inherit_tenancy` (BEFORE INSERT, a maintenance-owned definer)
--      stamps the pair over any declaration. A conclusion that names no claim
--      is ANL02 (23503). It locks the claims in id order, FOR NO KEY UPDATE:
--      the recording transaction may UPDATE the claim next, and two of them
--      under FOR SHARE would wait on each other (426 section 1 item 3).
--   4. `claims_analyses_inherit_tenancy` (AFTER UPDATE of the pair, WHEN it is
--      DISTINCT) derives the pair again for every analysis that concludes on a
--      re-tenanted claim. A public result keeps the owner the row had.
--   5. `analyses_row_guard`: only a privileged writer changes
--      `concluded_claim_ids` or `visibility` (ANL03), as 115's
--      `analyses_owner_immutable` rules the owner.
--   6. Row security, ENABLEd and FORCEd: 426's policy set.
--   7. `epigraph_node_tenancy` (426's body) and
--      `epigraph_provenance_record_tenancy` (421's), both md5-guarded, answer
--      with the row's pair; `analyses_provenance_log_inherit_tenancy` makes the
--      ledger rows follow it; existing ledger rows are re-stamped and existing
--      edges with a group-visible analysis endpoint are met again (426
--      section 8's statement: never widened).
--      `analyses_declared_edges_follow` is 470's trigger for this table: an
--      edge DECLARED private is settled when its analysis changes hands. One
--      whose declaration leaves no room for the group its analysis has now is
--      counted by the backfill as held, keeps its tuple, and is settled at the
--      next change, as 470 left the edges it found.
--   8. `entity_types.tenancy_tier` = 'columns' for `analysis`.
--
-- NOT changed:
--   * grants: the application role keeps SELECT and INSERT only (118).
--   * re-tenanting an analysis does not meet its edges without a claim end
--     (`analyzes`, `interpreted_by`) again, as 426 left an experiment's.
--   * `epigraph_propagate_tenancy` still meets an analysis endpoint as
--     ('public', world), as it does an experiment's (426).
--   * `gap_analyses` and `analysis_methods`, which name analyses by id.
--
-- ===================================================================
-- 3. DEPLOY AND UNDO
-- ===================================================================
--
-- Apply as the maintenance role or a superuser: ANL01 refuses a migrator that
-- cannot read every row, whenever `analyses` holds one.
--
-- Locks: SHARE ROW EXCLUSIVE on `claims`, then ACCESS EXCLUSIVE on `analyses`,
-- held through the backfill. Migrate in a write-quiet window; a lock not taken
-- within the 3 s `lock_timeout` aborts with nothing changed.
--
-- DEPLOY ORDER: migrate, then restart on the binary built with this change
-- without a pause. A binary from before it names no conclusions, so an analysis
-- it records in between is readable to its writer's own group only, and its
-- `POST /api/v1/analyses` (an unstamped session) is refused. An older OPERATOR
-- binary rolls back a restrict / reown / regroup batch over a claim that has
-- analyses, because its census does not expect the follow's updates.
-- `docs/deploy.md` has the statement that repairs a row recorded in between.
--
-- Undo (roll the binary back first): `docs/runbooks/472-undo.sql`, before
-- 470's (whose function a trigger here calls), 426's and 421's.

SET LOCAL lock_timeout = '3s';

LOCK TABLE public.claims IN SHARE ROW EXCLUSIVE MODE;
LOCK TABLE public.analyses IN ACCESS EXCLUSIVE MODE;

-- ===================================================================
-- 0. PRECONDITIONS
-- ===================================================================
DO $$
DECLARE reads_all boolean;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.analyses) THEN
        RETURN;
    END IF;
    SELECT r.rolsuper OR r.rolbypassrls INTO reads_all
      FROM pg_catalog.pg_roles r WHERE r.rolname = current_user;
    reads_all := COALESCE(reads_all, false)
        OR public.epigraph_bypass()
        OR COALESCE((SELECT pg_catalog.pg_has_role(current_user, 'epigraph_maintenance', 'MEMBER')
                      WHERE EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                                     WHERE rolname = 'epigraph_maintenance')), false);
    IF NOT reads_all THEN
        RAISE EXCEPTION 'ANL01: migration 472 derives analyses rows from claims and edges, which '
                        'are FORCEd, and role % cannot read every row of them (not a superuser, '
                        'no BYPASSRLS, not a member of epigraph_maintenance); nothing was '
                        'changed. Run as a superuser or maintenance login.', current_user
            USING ERRCODE = '42501';
    END IF;
END $$;

DO $$
DECLARE v_node text; v_rec text;
BEGIN
    SELECT md5(p.prosrc) INTO v_node FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_node_tenancy(uuid, text)');
    SELECT md5(p.prosrc) INTO v_rec FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_provenance_record_tenancy(text, uuid)');
    IF v_node IS DISTINCT FROM '97241dbf3627cd87e3192465e7a84b51'
       OR v_rec IS DISTINCT FROM 'e8dba2280d94559639f661de2c87d73c' THEN
        RAISE EXCEPTION '472: epigraph_node_tenancy (prosrc md5 %) or '
                        'epigraph_provenance_record_tenancy (%) is not the body 472 builds on '
                        '(426''s and 421''s). Another migration re-bodied it; nothing was changed',
                        COALESCE(v_node, '(absent)'), COALESCE(v_rec, '(absent)')
              USING ERRCODE = '55000',
                    HINT = 'Re-state the MERGED body in a later migration instead.';
    END IF;
    -- A column of one of these names is not this file's.
    IF EXISTS (SELECT 1 FROM information_schema.columns
                WHERE table_schema = 'public' AND table_name = 'analyses'
                  AND column_name IN ('owner_group_id', 'visibility', 'concluded_claim_ids')) THEN
        RAISE EXCEPTION '472: public.analyses already has a tenancy column this file did not '
                        'create. Reconcile by hand, then re-run'
              USING ERRCODE = '55000';
    END IF;
END $$;

-- The definers below run as their owner, which is subject to row security and
-- reaches the FORCEd kernel through `epigraph_definer_bypass()`. A runner
-- session with `row_security = off` would make those frames raise.
SELECT pg_catalog.set_config('row_security', 'on', true);

-- ===================================================================
-- 1. THE COLUMNS, NULLABLE UNTIL THE DERIVATION HAS RUN
-- ===================================================================
ALTER TABLE public.analyses
    ADD COLUMN concluded_claim_ids uuid[] NOT NULL DEFAULT '{}'::uuid[],
    ADD COLUMN owner_group_id uuid,
    ADD COLUMN visibility character varying(16);

-- ===================================================================
-- 2. THE DERIVATION (section 1's rule)
-- ===================================================================
-- `p_owner` is the group that owns a result no single group decides: the
-- writer's own at INSERT, the row's current owner when a claim is re-tenanted,
-- NULL in the backfill and for a session without a principal. A named claim
-- that does not exist counts as a group of its own, so the answer is the
-- agent's personal group, never `public`: only a claim deleted after the
-- INSERT is one, since the INSERT stamp refuses a missing one. VOLATILE, so a
-- caller that has just waited for a row lock reads what the other transaction
-- committed. Not granted: it would answer for any claim id.
CREATE FUNCTION public.epigraph_analysis_conclusion_tenancy(
    p_claims uuid[], p_agent uuid, p_owner uuid)
RETURNS TABLE (g uuid, v character varying(16))
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE n_found bigint; private_groups uuid[]; own uuid; gone boolean;
BEGIN
    SELECT count(*),
           COALESCE(array_agg(DISTINCT c.owner_group_id)
                        FILTER (WHERE c.visibility <> 'public'), '{}'::uuid[])
      INTO n_found, private_groups
      FROM public.claims c WHERE c.id = ANY (p_claims);
    gone := n_found < (SELECT count(DISTINCT u.id) FROM unnest(p_claims) AS u(id));

    IF cardinality(private_groups) = 1 AND NOT gone THEN
        RETURN QUERY SELECT private_groups[1], 'group'::character varying(16);
        RETURN;
    END IF;

    IF cardinality(private_groups) = 0 AND NOT gone AND p_owner IS NOT NULL THEN
        own := p_owner;
    ELSE
        -- Looked up before it is minted: `epigraph_ensure_personal_group`
        -- refuses an agent whose membership was revoked, and the group still
        -- owns that agent's rows.
        SELECT pg.id INTO own FROM public.groups pg
         WHERE pg.did_key = 'did:epigraph:personal:' || p_agent::text
           AND pg.kind = 'personal' AND pg.created_by_agent_id = p_agent;
        IF own IS NULL THEN
            own := public.epigraph_ensure_personal_group(p_agent);
        END IF;
    END IF;
    RETURN QUERY SELECT own,
        (CASE WHEN n_found > 0 AND cardinality(private_groups) = 0 AND NOT gone
              THEN 'public' ELSE 'group' END)::character varying(16);
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_analysis_conclusion_tenancy(uuid[], uuid, uuid)
    FROM PUBLIC;

-- ===================================================================
-- 3. DERIVE EXISTING ROWS
-- ===================================================================
UPDATE public.analyses a
   SET concluded_claim_ids = k.ids
  FROM (SELECT e.source_id, array_agg(DISTINCT c.id ORDER BY c.id) AS ids
          FROM public.edges e JOIN public.claims c ON c.id = e.target_id
         WHERE e.source_type = 'analysis' AND e.target_type = 'claim'
           AND e.relationship IN ('concludes', 'provides_evidence')
         GROUP BY e.source_id) k
 WHERE k.source_id = a.id;

DO $$
DECLARE r record; t record; n_public bigint; n_group bigint; n_none bigint;
BEGIN
    FOR r IN SELECT a.id, a.concluded_claim_ids, a.agent_id FROM public.analyses a ORDER BY a.id
    LOOP
        SELECT d.g, d.v INTO t
          FROM public.epigraph_analysis_conclusion_tenancy(
                   r.concluded_claim_ids, r.agent_id, NULL) d;
        UPDATE public.analyses SET owner_group_id = t.g, visibility = t.v WHERE id = r.id;
    END LOOP;
    SELECT count(*) FILTER (WHERE visibility = 'public'),
           count(*) FILTER (WHERE visibility = 'group'),
           count(*) FILTER (WHERE concluded_claim_ids = '{}')
      INTO n_public, n_group, n_none FROM public.analyses;
    RAISE NOTICE '472 backfill: analyses public=% group=% (of which without a conclusion=%)',
        n_public, n_group, n_none;
END $$;

ALTER TABLE public.analyses
    ALTER COLUMN owner_group_id SET NOT NULL,
    ALTER COLUMN visibility SET NOT NULL,
    ADD CONSTRAINT analyses_visibility_check CHECK (visibility IN ('public', 'group')),
    ADD CONSTRAINT analyses_owner_group_fkey
        FOREIGN KEY (owner_group_id) REFERENCES public.groups(id) ON DELETE RESTRICT,
    -- ('group', world) and ('group', seed) are rows nobody can read back (062).
    ADD CONSTRAINT analyses_group_needs_real_group CHECK (
        visibility <> 'group' OR owner_group_id NOT IN (
            '00000000-0000-0000-0000-000000000000'::uuid,
            '00000000-0000-0000-0000-00000000dead'::uuid));

-- The row policy's predicate, and the follow's lookup.
CREATE INDEX analyses_group_owner_idx
    ON public.analyses (owner_group_id) WHERE visibility = 'group';
CREATE INDEX analyses_concluded_claims_idx
    ON public.analyses USING gin (concluded_claim_ids);

-- ===================================================================
-- 4. THE WRITE SIDE: STAMPED FROM THE CONCLUSIONS, AND FOLLOWING THEM
-- ===================================================================
CREATE FUNCTION public.epigraph_analysis_inherit_tenancy() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE n_found bigint; t record;
BEGIN
    NEW.concluded_claim_ids := ARRAY(
        SELECT DISTINCT u.id FROM unnest(NEW.concluded_claim_ids) AS u(id) ORDER BY u.id);
    PERFORM 1 FROM public.claims c WHERE c.id = ANY (NEW.concluded_claim_ids)
      ORDER BY c.id FOR NO KEY UPDATE;
    GET DIAGNOSTICS n_found = ROW_COUNT;
    IF n_found <> cardinality(NEW.concluded_claim_ids) THEN
        RAISE EXCEPTION 'ANL02: epigraph tenancy: analyses.concluded_claim_ids names % claim(s) '
                        'and % exist', cardinality(NEW.concluded_claim_ids), n_found
            USING ERRCODE = '23503';
    END IF;
    -- Before the derivation, which may mint the agent's personal group: an
    -- unknown agent is the foreign key's refusal, not a group's.
    IF NOT EXISTS (SELECT 1 FROM public.agents g WHERE g.id = NEW.agent_id) THEN
        RAISE EXCEPTION 'epigraph tenancy: analyses.agent_id=% names no agent', NEW.agent_id
            USING ERRCODE = '23503', TABLE = 'analyses', CONSTRAINT = 'analyses_agent_id_fkey';
    END IF;
    SELECT d.g, d.v INTO t
      FROM public.epigraph_analysis_conclusion_tenancy(
               NEW.concluded_claim_ids, NEW.agent_id, public.epigraph_writer_group()) d;
    NEW.owner_group_id := t.g;
    NEW.visibility     := t.v;
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_analysis_inherit_tenancy() FROM PUBLIC;
CREATE TRIGGER analyses_inherit_tenancy
    BEFORE INSERT ON public.analyses
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_analysis_inherit_tenancy();

-- On the PARENT, so no trigger on `analyses` restamps its own row. Each row is
-- locked before its pair is derived: of two transactions that re-tenant two
-- conclusions of one analysis, the second derives from both changes.
CREATE FUNCTION public.epigraph_claim_analyses_follow() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE r record; t record;
BEGIN
    FOR r IN SELECT a.id FROM public.analyses a
              WHERE a.concluded_claim_ids @> ARRAY[NEW.id]
              ORDER BY a.id FOR NO KEY UPDATE
    LOOP
        SELECT a.owner_group_id, a.visibility, d.g, d.v INTO t
          FROM public.analyses a
         CROSS JOIN LATERAL public.epigraph_analysis_conclusion_tenancy(
                   a.concluded_claim_ids, a.agent_id, a.owner_group_id) d
         WHERE a.id = r.id;
        IF (t.owner_group_id, t.visibility) IS DISTINCT FROM (t.g, t.v) THEN
            UPDATE public.analyses SET owner_group_id = t.g, visibility = t.v WHERE id = r.id;
        END IF;
    END LOOP;
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_claim_analyses_follow() FROM PUBLIC;
CREATE TRIGGER claims_analyses_inherit_tenancy
    AFTER UPDATE OF owner_group_id, visibility ON public.claims
    FOR EACH ROW
    WHEN ((OLD.owner_group_id, OLD.visibility)
          IS DISTINCT FROM (NEW.owner_group_id, NEW.visibility))
    EXECUTE FUNCTION public.epigraph_claim_analyses_follow();

-- Invoker: it reads no table.
CREATE FUNCTION public.epigraph_analysis_row_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF (OLD.concluded_claim_ids, OLD.visibility)
           IS DISTINCT FROM (NEW.concluded_claim_ids, NEW.visibility)
       AND NOT public.epigraph_session_is_privileged_writer() THEN
        RAISE EXCEPTION 'ANL03: epigraph tenancy: an UPDATE of analyses.% changes its conclusions '
                        'or its visibility; both follow the claims it was recorded with, and only '
                        'a maintenance session changes them', OLD.id
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_analysis_row_guard() FROM PUBLIC;
CREATE TRIGGER analyses_row_guard
    BEFORE UPDATE OF concluded_claim_ids, visibility ON public.analyses
    FOR EACH ROW EXECUTE FUNCTION public.epigraph_analysis_row_guard();

CREATE TRIGGER analyses_owner_immutable
    BEFORE UPDATE OF owner_group_id ON public.analyses
    FOR EACH ROW
    WHEN (OLD.owner_group_id IS DISTINCT FROM NEW.owner_group_id)
    EXECUTE FUNCTION public.epigraph_owner_immutable_guard();

-- ===================================================================
-- 5. ROW SECURITY: 426's policy set
-- ===================================================================
ALTER TABLE public.analyses ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.analyses FORCE ROW LEVEL SECURITY;

CREATE POLICY analyses_tenancy ON public.analyses FOR ALL TO PUBLIC
    USING ((SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR visibility = 'public'
        OR owner_group_id = ANY ((SELECT public.epigraph_session_groups())::uuid[]))
    WITH CHECK ((SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR owner_group_id = ANY ((SELECT public.epigraph_writable_groups())::uuid[]));

-- 115's DELETE rule.
CREATE POLICY analyses_delete_owner ON public.analyses AS RESTRICTIVE FOR DELETE TO PUBLIC
    USING ((SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR owner_group_id = ANY ((SELECT public.epigraph_writable_groups())::uuid[]));

-- 126's census, refusal-only (class T-PLAN), as `experiments` (426).
CREATE POLICY analyses_elevated_no_insert ON public.analyses
    AS RESTRICTIVE FOR INSERT TO epigraph_app
    WITH CHECK (NOT (SELECT public.epigraph_is_elevated()));
CREATE POLICY analyses_elevated_no_update ON public.analyses
    AS RESTRICTIVE FOR UPDATE TO epigraph_app
    USING (NOT (SELECT public.epigraph_is_elevated()));
CREATE POLICY analyses_elevated_no_delete ON public.analyses
    AS RESTRICTIVE FOR DELETE TO epigraph_app
    USING (NOT (SELECT public.epigraph_is_elevated()));

-- ===================================================================
-- 6. THE ORACLES: 426's and 421's bodies with the analysis arm
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_node_tenancy(p_id uuid, p_type text)
RETURNS TABLE (g uuid, v character varying(16))
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF p_type = 'claim' THEN
        RETURN QUERY SELECT c.owner_group_id, c.visibility FROM public.claims c WHERE c.id = p_id;
    ELSIF p_type = 'evidence' THEN
        RETURN QUERY SELECT e.owner_group_id, e.visibility FROM public.evidence e WHERE e.id = p_id;
    ELSIF p_type = 'workflow' THEN
        -- 219: a plan's row carries its tenancy since 183.
        RETURN QUERY SELECT w.owner_group_id, w.visibility FROM public.workflows w WHERE w.id = p_id;
    ELSIF p_type = 'paper' THEN
        -- 246: a paper's row carries its ingest's tenancy.
        RETURN QUERY SELECT p.owner_group_id, p.visibility FROM public.papers p WHERE p.id = p_id;
    ELSIF p_type = 'frame' THEN
        -- 258: the four registries carry their tenancy since 062.
        RETURN QUERY SELECT f.owner_group_id, f.visibility FROM public.frames f WHERE f.id = p_id;
    ELSIF p_type = 'context' THEN
        RETURN QUERY SELECT x.owner_group_id, x.visibility FROM public.contexts x WHERE x.id = p_id;
    ELSIF p_type = 'perspective' THEN
        RETURN QUERY SELECT p.owner_group_id, p.visibility FROM public.perspectives p WHERE p.id = p_id;
    ELSIF p_type = 'community' THEN
        RETURN QUERY SELECT m.owner_group_id, m.visibility FROM public.communities m WHERE m.id = p_id;
    ELSIF p_type = 'agent' THEN
        -- 405: a group author node carries its ingest's tenancy. Every other
        -- agent (no scope) finds no row here and gets the old answer below.
        RETURN QUERY SELECT a.scope_group_id, 'group'::character varying(16)
                       FROM public.agents a
                      WHERE a.id = p_id AND a.scope_group_id IS NOT NULL;
    ELSIF p_type = 'experiment' THEN
        -- 426: an experiment carries its hypothesis's tenancy.
        RETURN QUERY SELECT q.owner_group_id, q.visibility FROM public.experiments q WHERE q.id = p_id;
    ELSIF p_type = 'experiment_result' THEN
        -- 426: a result carries its experiment's tenancy.
        RETURN QUERY SELECT k.owner_group_id, k.visibility
                       FROM public.experiment_results k WHERE k.id = p_id;
    ELSIF p_type = 'analysis' THEN
        -- 472: an analysis carries the tenancy of the claims it concludes on.
        RETURN QUERY SELECT y.owner_group_id, y.visibility FROM public.analyses y WHERE y.id = p_id;
    END IF;
    -- An edge pointing at an unscoped agent or a task has no tenancy of its own,
    -- so it contributes 'public' to the meet and never BLOCKS privatization.
    IF NOT FOUND THEN
        RETURN QUERY SELECT '00000000-0000-0000-0000-000000000000'::uuid,
                            'public'::character varying(16);
    END IF;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_node_tenancy(uuid, text) FROM PUBLIC;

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
REVOKE EXECUTE ON FUNCTION public.epigraph_provenance_record_tenancy(text, uuid) FROM PUBLIC;

-- The ledger rows about an analysis: re-stamped once, then following it.
UPDATE public.provenance_log p
   SET owner_group_id = a.owner_group_id, visibility = a.visibility
  FROM public.analyses a
 WHERE p.record_type = 'analysis' AND p.record_id = a.id AND p.tenancy_basis = 'record'
   AND (p.owner_group_id, p.visibility) IS DISTINCT FROM (a.owner_group_id, a.visibility);

CREATE TRIGGER analyses_provenance_log_inherit_tenancy
    AFTER UPDATE ON public.analyses
    FOR EACH ROW
    WHEN ((OLD.owner_group_id, OLD.visibility)
          IS DISTINCT FROM (NEW.owner_group_id, NEW.visibility))
    EXECUTE FUNCTION public.epigraph_provenance_log_follow('analysis');

-- 470: an edge declared private ends or starts its hold when an endpoint
-- changes hands. One such trigger is on every table `epigraph_node_tenancy`
-- reads, and `analyses` is one from here on.
CREATE TRIGGER analyses_declared_edges_follow
    AFTER UPDATE OF owner_group_id, visibility ON public.analyses
    FOR EACH ROW
    WHEN ((OLD.owner_group_id, OLD.visibility)
          IS DISTINCT FROM (NEW.owner_group_id, NEW.visibility))
    EXECUTE FUNCTION public.epigraph_declared_edges_follow('analysis');

-- ===================================================================
-- 7. THE ONE-TIME RE-MEET OF EDGES WITH A GROUP-VISIBLE ANALYSIS ENDPOINT
--
-- 426 section 8's statement. An edge takes the meet only when the meet is
-- `group`, never widens, and keeps every group it already requires. One that
-- would need three groups is held and counted; one with a dangling endpoint is
-- skipped and counted.
-- ===================================================================
DO $$
DECLARE v_summary text; v_total bigint; v_held bigint; v_dangling bigint;
BEGIN
    WITH analysis_edges AS (
        SELECT x.id FROM public.edges x
          JOIN public.analyses r ON x.source_type = 'analysis' AND x.source_id = r.id
         WHERE r.visibility <> 'public'
        UNION
        SELECT x.id FROM public.edges x
          JOIN public.analyses r ON x.target_type = 'analysis' AND x.target_id = r.id
         WHERE r.visibility <> 'public'
    ), m AS (
        SELECT e2.id, e2.relationship,
               e2.source_id, e2.source_type, e2.target_id, e2.target_type,
               e2.visibility AS old_v, e2.owner_group_id AS old_g,
               e2.co_owner_group_id AS old_co,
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
          FROM analysis_edges k
          JOIN public.edges e2 ON e2.id = k.id
          CROSS JOIN LATERAL public.epigraph_node_tenancy(e2.source_id, e2.source_type) s
          CROSS JOIN LATERAL public.epigraph_node_tenancy(e2.target_id, e2.target_type) t
    ), n AS (
        SELECT m.*,
               ARRAY(SELECT DISTINCT x
                       FROM unnest(ARRAY[m.co,
                                         CASE WHEN m.old_v = 'group' THEN m.old_g END,
                                         CASE WHEN m.old_v = 'group' THEN m.old_co END]) x
                      WHERE x IS NOT NULL AND x <> m.g) AS others
          FROM m
         WHERE m.v = 'group'
    ), d AS (
        SELECT n.id, n.relationship, n.g, n.v, n.others[1] AS co,
               cardinality(n.others) > 1 AS held,
               (public.validate_edge_reference(n.source_id, n.source_type)
                AND public.validate_edge_reference(n.target_id, n.target_type)) AS refs_ok,
               CASE WHEN n.old_v = 'public' THEN 'public to group'
                    WHEN n.others[1] IS NOT NULL AND n.old_co IS NULL THEN 'group to co-owned'
                    WHEN n.old_g IS DISTINCT FROM n.g THEN 'group to another group'
                    ELSE 'co-owner changed' END AS transition
          FROM n
         WHERE (n.old_g, n.old_v, n.old_co) IS DISTINCT FROM (n.g, n.v, n.others[1])
    ), upd AS (
        UPDATE public.edges e
           SET owner_group_id    = d.g,
               visibility        = d.v,
               co_owner_group_id = d.co
          FROM d
         WHERE e.id = d.id
           AND NOT d.held
           AND d.refs_ok
        RETURNING d.relationship, d.transition
    ), counts AS (
        SELECT relationship, transition, count(*) AS n FROM upd GROUP BY 1, 2
    )
    SELECT COALESCE((SELECT sum(n) FROM counts), 0),
           COALESCE((SELECT string_agg(format('%s %s: %s', relationship, transition, n), '; '
                                       ORDER BY relationship, transition) FROM counts), 'none'),
           (SELECT count(*) FROM d WHERE d.held AND d.refs_ok),
           (SELECT count(*) FROM d WHERE NOT d.refs_ok)
      INTO v_total, v_summary, v_held, v_dangling;
    RAISE NOTICE '472: re-met % edge(s) with a group-private analysis '
                 'endpoint (%); % held (they need three groups); % skipped with a dangling '
                 'endpoint', v_total, v_summary, v_held, v_dangling;
END $$;

-- ===================================================================
-- 8. THE REGISTRY, OWNERSHIP (guarded on the role, as 426's), COMMENTS
-- ===================================================================
UPDATE public.entity_types SET tenancy_tier = 'columns' WHERE type_name = 'analysis';

DO $$
DECLARE f text;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        FOREACH f IN ARRAY ARRAY[
            'epigraph_analysis_conclusion_tenancy(uuid[], uuid, uuid)',
            'epigraph_analysis_inherit_tenancy()',
            'epigraph_claim_analyses_follow()',
            'epigraph_node_tenancy(uuid, text)',
            'epigraph_provenance_record_tenancy(text, uuid)'] LOOP
            EXECUTE 'ALTER FUNCTION public.' || f || ' OWNER TO epigraph_maintenance';
        END LOOP;
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 472 definer '
                     'bodies stay owned by the migration runner.';
    END IF;
END $$;

COMMENT ON COLUMN public.analyses.concluded_claim_ids IS
    'The claims the analysis concludes on, stated by its writer at INSERT. They decide who reads '
    'it (owner_group_id, visibility); a later `concludes` edge does not (migration 472).';
COMMENT ON COLUMN public.analyses.owner_group_id IS
    'Derived from concluded_claim_ids at INSERT and again when one of those claims changes its '
    'pair (migration 472, epigraph_analysis_conclusion_tenancy). Never declared by a writer.';
COMMENT ON COLUMN public.analyses.visibility IS
    'public when every concluded claim exists and is public, else group; see owner_group_id '
    '(migration 472).';
