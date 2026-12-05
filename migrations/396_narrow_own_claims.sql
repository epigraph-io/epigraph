-- 396: a person narrows the visibility of their OWN claims from the app, when
-- the act removes no current reader or when it falls inside the undo window of
-- their own publicize or share (backlog c83619e4).
--
-- ===================================================================
-- 0. WHY
-- ===================================================================
--
-- `docs/tenancy/share-with-team.md` R2 made every narrowing maintenance-only:
-- the app widened (206's `epigraph_publicize_claims`, group to public;
-- `epigraph_share_claims_with_team`, home to a team) and never narrowed, and a
-- person who published or shared a claim of their own by mistake had to ask
-- an operator (`epigraph-operator restrict-claims` / `regroup-claims`). An
-- operator ruling (recorded in backlog c83619e4) reconciles R2 with the
-- earlier rule that people may push their own claims private: a person may
-- narrow their own claims from the app when
--
--   (a) the act removes no current reader (`readers_losing = 0`), or
--   (b) it falls inside the undo window of the caller's OWN publicize or
--       share of those claims (same actor, same claims, same groups),
--
-- and every other narrowing stays maintenance-only (SHR11).
--
-- ===================================================================
-- 1. WHAT THIS FILE ADDS
-- ===================================================================
--
--   1. `share_settings`: one row, `undo_window` (default 48 hours, R3/R7's
--      "configurable"), written on a maintenance session only, in 207's
--      settings-row shape. No row: no window (fail closed: only (a) admits).
--   2. A RESTRICTIVE INSERT policy on `security_events`: the event types
--      `claim.publicized`, `claim.shared_with_team` and `claim.narrowed` are
--      written by the definers only (207's `bug_report.` pattern). 077 lets an
--      application session append its own attributed rows; from this file on
--      a `claim.publicized` / `claim.shared_with_team` row is AUTHORITY (it
--      opens an undo window), so a session that could write one could forge
--      its own window.
--   3. `epigraph_reads_group(agent, group)`: whether `agent`'s resolved viewer
--      reads `group` (`Viewer::resolve`: its live memberships, 236's unbound
--      twin with 164's and 235's lapse rules and 165's role-derived arm, plus
--      234's read arm: an operated agent reads the teams its live human is a
--      member of). Maintenance only (EXECUTE for its owner).
--   4. `epigraph_narrowing_readers_losing(from_public, from_group, to_group)`:
--      the count of readers the act removes. Maintenance only.
--   5. `epigraph_narrowing_built_on(claim, target, since)`: R8's "built on"
--      test for an act admitted by the window. Maintenance only.
--   6. `epigraph_narrow_claims(claim_ids, to, reason)`: THE act, SECURITY
--      DEFINER, EXECUTE for `epigraph_app`. The MCP tool `narrow_claims` and
--      `POST /api/v1/claims/narrow` call it through
--      `epigraph_engine::visibility_act::narrow_claims`.
--
-- ===================================================================
-- 2. THE ACT: epigraph_narrow_claims(p_claim_ids, p_to, p_reason)
-- ===================================================================
--
-- `p_to`:
--   * `group`: leave public; the claim keeps its owner group and becomes
--     `('group', owner)`. The inverse of publicize.
--   * `private`: leave a team; the claim moves to the caller's home group
--     (its operator group, else its personal group, as share computes it),
--     `('group', home)`. The inverse of share. A PUBLIC claim is refused
--     (`refused_not_narrowable`): narrow it to `group` first, so each act is
--     the inverse of exactly one widening act and is measured against it.
--
-- WHO. The session principal (`epigraph_principal_id()`), never an argument.
-- It must be a PERSON: a human principal (309's `epigraph_is_human_principal`,
-- 310's rule for "a person ... their own") that is not an operated agent
-- (`epigraph_human_of(principal, false)` is itself or NULL, 242's test).
-- Otherwise every readable claim is `refused_not_person`. The claim must be
-- the caller's OWN: written by the caller, or by an agent whose human (any
-- link state) is the caller, since an operated agent's writes are its human's
-- work and land in its human's home group. Anything else is
-- `refused_not_own` (another agent's claim is refused).
--
-- CLASSIFICATION, per distinct id, under a `FOR NO KEY UPDATE` lock taken in
-- id order first (206's header: decided on the rows it writes):
--   not_found               not a claim, or one the caller cannot read
--                           (answered as missing, never "exists, forbidden");
--   refused_not_person      above;
--   refused_not_own         above;
--   refused_no_home         `private` and the caller has no home group;
--   refused_not_narrowable  `group` on a non-public claim, or `private` on a
--                           public claim or one already in the home group;
--   refused_not_member      `group` on a claim whose owner group the caller is
--                           not a live member of (it would leave the
--                           caller's own reach: an operator act);
--   refused_sealed          the claim is sealed (`claim_encryption`): its key
--                           epoch belongs to its group;
--   refused_readers_losing  (SHR11) `readers_losing > 0` and no undo window
--                           of the caller's own act covers it;
--   refused_built_on        (SHR13, R8) inside the window, but someone outside
--                           the audience the claim narrows to has built on it
--                           since the act;
--   narrow                  admitted: `admitted_by` is `no_reader_loses` or
--                           `undo_window`.
-- Any outcome but `narrow` returns the classification (with `readers_losing`
-- where it was computed) and changes nothing: all or nothing.
--
-- READERS_LOSING (`epigraph_narrowing_readers_losing`):
--   * leaving PUBLIC for `('group', G)`: the public audience includes the
--     guest surface (`Viewer::public_only`), which no group holds, so the
--     count is 1 (that audience) plus every registered agent that does not
--     read G. It is never 0: leaving public is admitted by the window only.
--   * a group S to a group T: every candidate reader of S that reads S and
--     does not read T, by `epigraph_reads_group`. Candidates are the agents
--     with an unrevoked membership row in S and the agents operated by
--     (operator link, or 149's client allowance) one of them (234's arm).
--     A reader DERIVED from a role binding (165) holds no row, and listing
--     those per candidate is 165's roster oracle and 8377cf18's cost, so each
--     live role binding on S whose role has no live binding on T counts as
--     one reader losing: conservative (a binding with no current holder still
--     refuses), never an undercount of a whole role audience.
--
-- THE UNDO WINDOW. `share_settings.undo_window`, read live. The act's audit
-- row, written by the definers only (section 1, item 2):
--   * `group`: a `claim.publicized` row by the caller (`agent_id`), naming the
--     claim in `claim_ids` and its CURRENT owner in `owner_group_ids`;
--   * `private`: a `claim.shared_with_team` row by the caller naming the claim,
--     `to_group_id` its current owner and `from_group_id` the caller's home;
-- with `created_at >= now() - undo_window`. The latest such row is the act.
-- Only a row this file's policy could have vetted counts: `created_at` at or
-- after `share_settings.audit_trusted_from` (the time 396 was applied; before
-- it an application session could append these event types itself) and not
-- after `now()` (a row dated in the future is not an act that happened). The
-- policy's privileged arms also require `created_at = now()`, so from 396 on
-- no row of these types carries a date other than its insert time (a
-- superuser or the table owner, who skip row security, excepted). The
-- migration reports, as a NOTICE, any existing row of these types dated in
-- the future: such a row can only have been written by hand and would open a
-- window when its date arrives (README predeploy check).
--
-- R8, BUILT ON (`epigraph_narrowing_built_on`), checked only when the window
-- admits (with no reader losing there is no one to have built on it). Since
-- the act's `created_at`, a row on the claim
--   * of `evidence`, `mass_functions`, `reasoning_traces` or `challenges`
--     that is writer-owned (114, 168: by construction a writer outside the
--     claim's owner group);
--   * of `mass_functions` whose `source_agent_id`, or of `challenges` whose
--     `challenger_id`, does not read the target group;
--   * of `edges`, incident to the claim, whose `signer_id` does not read the
--     target group.
-- Residual: an unsigned edge, or an evidence row or trace a member of the
-- source group wrote through its own membership (stamped with the claim's
-- tenancy, not writer-owned, and carrying no author column), is not seen.
--
-- WHAT MOVES. One UPDATE of `claims` (`visibility` for `group`,
-- `owner_group_id` for `private`), re-checked against the classified owner
-- (a short count raises VIS04, 40001, nothing changed). 072's propagation
-- trigger narrows every claim-derived row with it (evidence, BBAs, traces,
-- triples, scoped beliefs, ...; writer-owned rows and an outsider's challenge
-- by their own rules, 114 and 168; pinned evidence stays group) and re-meets
-- the claim's own edges (a DECLARED edge only narrows, 284). The edges on the
-- claims' EVIDENCE are not reached by that trigger (share and publicize
-- re-meet them in their bodies), so this act re-meets them too, by the same
-- rule, inverted for narrowing:
--   * an edge that sat on its endpoint meet before the act (derived), or a
--     DECLARED one (260), takes `epigraph_edge_declared_meet(declaration,
--     meet after)`: the meet, or its declaration intersected with it;
--   * an edge OFF its meet and not declared (narrower than the meet, as 072's
--     no-widening arm leaves one) takes its CURRENT tuple intersected with
--     the meet after (passed to the same rule as if declared), so it is never
--     widened to the meet;
--   * only a `group` result is written (the meet after a narrowing is group).
-- The atlas layout epoch bumps through 197's `claims_atlas_layout_narrowed`.
-- Nothing is refolded: a cached belief folded for a wider audience admits
-- only what that audience reads, so it leaks nothing to a narrower one.
--
-- AUDIT. One `security_events` row, `claim.narrowed`, attributed to the
-- principal: `claim_ids`, `to`, `from_group_ids`, `to_group_ids`,
-- `readers_losing` (the sum), `admitted_no_reader_loses`,
-- `admitted_undo_window`, `undo_event_ids` (the window acts), `reason`,
-- `evidence_edges_narrowed`, `declared_evidence_edges_held`, `migration`,
-- `session_user`.
--
-- WHOLE-CALL REFUSALS (VIS family, already registered): VIS01 (42501) no
-- principal; VIS03 (22023) a bad `p_to`, an empty reason, or not 1 to 500
-- ids; VIS04 (40001) a classified claim changed under the act.
--
-- SHAPE. 172's path (`pg_catalog, pg_temp`, every public name qualified),
-- with 206's write window (`public, pg_temp`) opened around the writes only,
-- as share and publicize do. Owner `epigraph_maintenance`. No temporary
-- table: the working state is in arrays (the 206 temp-table steering rule).
--
-- WHAT IT TRUSTS. The stamped `epigraph.principal_id` (209's and 310's trust
-- class) and 309's human evidence, which the application role can forge for
-- its OWN principal only by inserting a human `oauth_clients` row: a forger
-- reaches nothing beyond its own claims, under (a) or its own acts' window.
--
-- DEPLOY ORDER: migrate first. A binary with the `narrow_claims` tool calls
-- the definer and gets 42883 without it; an older binary never calls it.
-- UNDO: `docs/runbooks/396-undo.sql`.
-- **Applied to throwaway databases only, NOT to any deployed database.**
SET LOCAL lock_timeout = '3s';

-- ===================================================================
-- 1. THE SETTINGS ROW
-- ===================================================================
CREATE TABLE public.share_settings (
    singleton    boolean PRIMARY KEY DEFAULT true
                     CONSTRAINT share_settings_singleton CHECK (singleton),
    undo_window  interval NOT NULL DEFAULT interval '48 hours'
                     CONSTRAINT share_settings_undo_window
                     CHECK (undo_window >= interval '0' AND undo_window <= interval '30 days'),
    audit_trusted_from timestamptz NOT NULL DEFAULT pg_catalog.now(),
    updated_at   timestamptz NOT NULL DEFAULT pg_catalog.now(),
    updated_by   text NOT NULL DEFAULT session_user
);
COMMENT ON TABLE public.share_settings IS
    'Migration 396: one row (singleton = true). undo_window: how long after a person''s own '
    'publicize or share they may narrow those claims back from the app (epigraph_narrow_claims). '
    'audit_trusted_from: audit rows dated before it (written before 396 restricted who may '
    'write them) never open a window. Absent means no window. Written on a maintenance session '
    'only; the application role may only read it.';
INSERT INTO public.share_settings (singleton) VALUES (true);

REVOKE ALL ON public.share_settings FROM PUBLIC;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        -- 077's ALTER DEFAULT PRIVILEGES handed the app role DML on the new
        -- table; take it back and leave SELECT (the window is not a secret).
        EXECUTE 'REVOKE ALL ON public.share_settings FROM epigraph_app';
        EXECUTE 'GRANT SELECT ON public.share_settings TO epigraph_app';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON public.share_settings '
                'TO epigraph_maintenance';
    END IF;
END $$;

-- ===================================================================
-- 2. THE VISIBILITY ACTS' AUDIT ROWS ARE THE DEFINERS'
-- ===================================================================
DROP POLICY IF EXISTS security_events_visibility_act_privileged ON public.security_events;
CREATE POLICY security_events_visibility_act_privileged ON public.security_events
    AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (
        lower(btrim(event_type)) NOT IN ('claim.publicized', 'claim.shared_with_team',
                                         'claim.narrowed')
        OR ((SELECT public.epigraph_bypass()) AND created_at = pg_catalog.now())
        OR ((SELECT public.epigraph_definer_bypass()) AND created_at = pg_catalog.now()));

-- A row of these types dated in the future was written by hand (the acts
-- write their insert time): reported, never trusted (section 2).
DO $$
DECLARE v_future bigint;
BEGIN
    SELECT count(*) INTO v_future FROM public.security_events e
     WHERE lower(btrim(e.event_type)) IN ('claim.publicized', 'claim.shared_with_team',
                                          'claim.narrowed')
       AND e.created_at > pg_catalog.now();
    IF v_future > 0 THEN
        RAISE NOTICE '396: % visibility-act audit row(s) are dated in the future; none can '
                     'open an undo window before its date (see the README predeploy check)',
                     v_future;
    END IF;
END $$;

-- ===================================================================
-- 3. WHO READS A GROUP
-- ===================================================================
CREATE FUNCTION public.epigraph_reads_group(p_agent uuid, p_group uuid)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT p_agent IS NOT NULL AND p_group IS NOT NULL AND (
        EXISTS (SELECT 1 FROM public.epigraph_live_memberships_unbound(p_agent) m
                 WHERE m.group_id = p_group)
        -- 234: an operated agent reads the teams its live human is a member of.
        OR EXISTS (
            SELECT 1
              FROM public.groups g
              JOIN public.group_memberships hm
                ON hm.group_id = g.id AND hm.revoked_at IS NULL
             WHERE g.id = p_group
               AND g.kind IN ('team', 'community')
               AND g.status = 'active'
               AND hm.agent_id = public.epigraph_human_of(p_agent, true)
               AND hm.agent_id <> p_agent
               AND public.epigraph_is_human_operator(hm.agent_id)))
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_reads_group(uuid, uuid) FROM PUBLIC;

-- ===================================================================
-- 4. READERS LOSING
-- ===================================================================
CREATE FUNCTION public.epigraph_narrowing_readers_losing(
    p_from_public boolean, p_from_group uuid, p_to_group uuid)
RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    WITH direct_s AS (
        SELECT m.agent_id FROM public.group_memberships m
         WHERE m.group_id = p_from_group AND m.revoked_at IS NULL
    ), direct_t AS (
        SELECT m.agent_id FROM public.group_memberships m
         WHERE m.group_id = p_to_group AND m.revoked_at IS NULL
    ), cand_s AS (
        SELECT d.agent_id FROM direct_s d
        UNION
        SELECT l.agent_id FROM public.operator_links l
         WHERE NOT l.retired AND l.operator_id IN (SELECT d.agent_id FROM direct_s d)
        UNION
        SELECT r.agent_id FROM public.author_binding_clients r
         WHERE r.revoked_at IS NULL AND r.operator_id IN (SELECT d.agent_id FROM direct_s d)
    ), cand_t AS (
        SELECT d.agent_id FROM direct_t d
        UNION
        SELECT l.agent_id FROM public.operator_links l
         WHERE NOT l.retired AND l.operator_id IN (SELECT d.agent_id FROM direct_t d)
        UNION
        SELECT r.agent_id FROM public.author_binding_clients r
         WHERE r.revoked_at IS NULL AND r.operator_id IN (SELECT d.agent_id FROM direct_t d)
    )
    SELECT CASE
      WHEN p_from_public THEN
        -- The guest audience, plus every registered agent that does not read
        -- the target (a reader of the target is one of its candidates, or
        -- derived from a role binding and so not counted as staying: the
        -- count only over-states).
        1 + GREATEST(0, (SELECT count(*) FROM public.agents)
                        - (SELECT count(*) FROM cand_t c
                            WHERE public.epigraph_reads_group(c.agent_id, p_to_group)))
      ELSE
        (SELECT count(*) FROM cand_s c
          WHERE public.epigraph_reads_group(c.agent_id, p_from_group)
            AND NOT public.epigraph_reads_group(c.agent_id, p_to_group))
        + (SELECT count(*) FROM public.group_role_bindings b
            WHERE b.group_id = p_from_group AND b.revoked_at IS NULL
              AND NOT EXISTS (SELECT 1 FROM public.group_role_bindings b2
                               WHERE b2.group_id = p_to_group AND b2.revoked_at IS NULL
                                 AND b2.role = b.role))
    END
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_narrowing_readers_losing(boolean, uuid, uuid)
    FROM PUBLIC;

-- ===================================================================
-- 5. R8: BUILT ON SINCE THE ACT
-- ===================================================================
CREATE FUNCTION public.epigraph_narrowing_built_on(
    p_claim uuid, p_target uuid, p_since timestamptz)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (
        SELECT 1 FROM public.mass_functions m
         WHERE m.claim_id = p_claim AND m.created_at >= p_since
           AND (m.writer_owned
                OR (m.source_agent_id IS NOT NULL
                    AND NOT public.epigraph_reads_group(m.source_agent_id, p_target))))
    OR EXISTS (
        SELECT 1 FROM public.challenges ch
         WHERE ch.claim_id = p_claim AND ch.created_at >= p_since
           AND (ch.writer_owned
                OR (ch.challenger_id IS NOT NULL
                    AND NOT public.epigraph_reads_group(ch.challenger_id, p_target))))
    OR EXISTS (
        SELECT 1 FROM public.evidence ev
         WHERE ev.claim_id = p_claim AND ev.created_at >= p_since AND ev.writer_owned)
    OR EXISTS (
        SELECT 1 FROM public.reasoning_traces rt
         WHERE rt.claim_id = p_claim AND rt.created_at >= p_since AND rt.writer_owned)
    OR EXISTS (
        SELECT 1 FROM public.edges e
         WHERE ((e.source_id = p_claim AND e.source_type = 'claim')
                OR (e.target_id = p_claim AND e.target_type = 'claim'))
           AND e.created_at >= p_since
           AND e.signer_id IS NOT NULL
           AND NOT public.epigraph_reads_group(e.signer_id, p_target))
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_narrowing_built_on(uuid, uuid, timestamptz)
    FROM PUBLIC;

-- ===================================================================
-- 6. THE ACT
-- ===================================================================
CREATE FUNCTION public.epigraph_narrow_claims(
    p_claim_ids uuid[], p_to text, p_reason text)
RETURNS TABLE (claim_id uuid, outcome text, readers_losing bigint, admitted_by text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE
    v_principal uuid := public.epigraph_principal_id();
    v_readable uuid[] := COALESCE(public.epigraph_session_groups(), ARRAY[]::uuid[]);
    v_human uuid;
    v_person boolean;
    v_home uuid;
    v_window interval;
    v_trusted_from timestamptz;
    v_ids uuid[];
    v_cls_ids uuid[];
    v_cls_out text[];
    v_cls_own uuid[];
    v_cls_tgt uuid[];
    v_cls_rl bigint[];
    v_cls_by text[];
    v_cls_ev uuid[];
    v_bad boolean;
    v_todo uuid[];
    v_moved bigint := 0;
    v_evidence uuid[];
    v_at_meet uuid[];
    v_ev_edges bigint := 0;
    v_decl_held bigint := 0;
BEGIN
    IF v_principal IS NULL THEN
        RAISE EXCEPTION 'VIS01: narrowing needs an authenticated principal; nothing was changed'
            USING ERRCODE = '42501';
    END IF;
    IF p_to IS NULL OR p_to NOT IN ('group', 'private') THEN
        RAISE EXCEPTION 'VIS03: narrow_claims takes to = ''group'' (leave public) or '
                        '''private'' (leave a team); nothing was changed' USING ERRCODE = '22023';
    END IF;
    IF p_reason IS NULL OR length(btrim(p_reason)) = 0 THEN
        RAISE EXCEPTION 'VIS03: narrow_claims needs a non-empty reason; nothing was changed'
            USING ERRCODE = '22023';
    END IF;
    SELECT array_agg(DISTINCT x) INTO v_ids FROM unnest(p_claim_ids) x WHERE x IS NOT NULL;
    IF v_ids IS NULL OR cardinality(v_ids) > 500 THEN
        RAISE EXCEPTION 'VIS03: narrow_claims takes 1 to 500 claim ids; nothing was changed'
            USING ERRCODE = '22023';
    END IF;

    -- A person, not an operated agent (section 2, WHO).
    v_human := public.epigraph_human_of(v_principal, false);
    v_person := public.epigraph_is_human_principal(v_principal)
                AND (v_human IS NULL OR v_human = v_principal);

    -- The caller's home group, as share computes it.
    SELECT a.operator_group_id INTO v_home FROM public.epigraph_operator_actor(v_principal) a;
    IF v_home IS NULL THEN
        SELECT g.id INTO v_home FROM public.groups g
         WHERE g.did_key = 'did:epigraph:personal:' || v_principal::text
           AND g.kind = 'personal';
    END IF;

    -- The window, read live; no row is no window.
    SELECT s.undo_window, s.audit_trusted_from INTO v_window, v_trusted_from
      FROM public.share_settings s WHERE s.singleton;
    v_window := COALESCE(v_window, interval '0');
    -- Only rows written since 396 vetted who may write them, and none from
    -- the future (section 2, THE UNDO WINDOW).
    v_trusted_from := GREATEST(pg_catalog.now() - v_window,
                               COALESCE(v_trusted_from, 'infinity'::timestamptz));

    -- Lock what may be acted on before classifying it (206's header).
    PERFORM 1 FROM public.claims c
      WHERE c.id = ANY(v_ids)
        AND (c.visibility::text = 'public' OR c.owner_group_id = ANY(v_readable))
      ORDER BY c.id FOR NO KEY UPDATE;

    WITH c0 AS (
        SELECT i.id,
               c.visibility::text AS vis,
               c.owner_group_id AS own,
               c.agent_id AS author,
               (c.id IS NOT NULL
                AND (c.visibility::text = 'public' OR c.owner_group_id = ANY(v_readable)))
                 AS readable
          FROM unnest(v_ids) AS i(id)
          LEFT JOIN public.claims c ON c.id = i.id
    ), c1 AS (
        SELECT c0.id, c0.vis, c0.own,
               CASE
                 WHEN NOT c0.readable THEN 'not_found'
                 WHEN NOT v_person THEN 'refused_not_person'
                 WHEN c0.author IS DISTINCT FROM v_principal
                      AND public.epigraph_human_of(c0.author, false) IS DISTINCT FROM v_principal
                   THEN 'refused_not_own'
                 WHEN p_to = 'private' AND v_home IS NULL THEN 'refused_no_home'
                 WHEN p_to = 'group' AND c0.vis <> 'public' THEN 'refused_not_narrowable'
                 WHEN p_to = 'private' AND (c0.vis <> 'group' OR c0.own = v_home)
                   THEN 'refused_not_narrowable'
                 WHEN p_to = 'group' AND NOT EXISTS (
                        SELECT 1 FROM public.epigraph_live_memberships(v_principal) m
                         WHERE m.group_id = c0.own)
                   THEN 'refused_not_member'
                 WHEN EXISTS (SELECT 1 FROM public.claim_encryption ce WHERE ce.claim_id = c0.id)
                   THEN 'refused_sealed'
                 ELSE 'candidate'
               END AS o,
               CASE WHEN p_to = 'group' THEN c0.own ELSE v_home END AS tgt
          FROM c0
    ), rl AS MATERIALIZED (
        -- Once per distinct (from, to), not once per claim.
        SELECT k.fp, k.own, k.tgt,
               public.epigraph_narrowing_readers_losing(k.fp, k.own, k.tgt) AS n
          FROM (SELECT DISTINCT c1.vis = 'public' AS fp, c1.own, c1.tgt
                  FROM c1 WHERE c1.o = 'candidate') k
    ), c2 AS (
        SELECT c1.*,
               r.n AS rl,
               CASE WHEN c1.o = 'candidate' THEN (
                    SELECT e.id FROM public.security_events e
                     WHERE e.agent_id = v_principal
                       AND e.success
                       AND e.created_at >= v_trusted_from
                       AND e.created_at <= pg_catalog.now()
                       AND (e.details -> 'claim_ids') @> pg_catalog.jsonb_build_array(c1.id)
                       AND CASE WHEN p_to = 'group' THEN
                                  e.event_type = 'claim.publicized'
                                  AND (e.details -> 'owner_group_ids')
                                      @> pg_catalog.jsonb_build_array(c1.own)
                                ELSE
                                  e.event_type = 'claim.shared_with_team'
                                  AND (e.details ->> 'to_group_id') = c1.own::text
                                  AND (e.details ->> 'from_group_id') = v_home::text
                           END
                     ORDER BY e.created_at DESC, e.id
                     LIMIT 1)
               END AS ev
          FROM c1
          LEFT JOIN rl r
            ON c1.o = 'candidate' AND r.fp = (c1.vis = 'public')
           AND r.own = c1.own AND r.tgt = c1.tgt
    ), c3 AS (
        SELECT c2.*,
               CASE
                 WHEN c2.o <> 'candidate' THEN c2.o
                 WHEN c2.rl = 0 THEN 'narrow'
                 WHEN c2.ev IS NULL THEN 'refused_readers_losing'
                 WHEN public.epigraph_narrowing_built_on(
                        c2.id, c2.tgt,
                        (SELECT e.created_at FROM public.security_events e WHERE e.id = c2.ev))
                   THEN 'refused_built_on'
                 ELSE 'narrow'
               END AS fo,
               CASE
                 WHEN c2.o <> 'candidate' THEN NULL
                 WHEN c2.rl = 0 THEN 'no_reader_loses'
                 WHEN c2.ev IS NULL THEN NULL
                 ELSE 'undo_window'
               END AS adm
          FROM c2
    )
    SELECT array_agg(c3.id ORDER BY c3.id),
           array_agg(c3.fo ORDER BY c3.id),
           array_agg(c3.own ORDER BY c3.id),
           array_agg(c3.tgt ORDER BY c3.id),
           array_agg(c3.rl ORDER BY c3.id),
           array_agg(CASE WHEN c3.fo = 'narrow' THEN c3.adm END ORDER BY c3.id),
           array_agg(CASE WHEN c3.fo = 'narrow' AND c3.adm = 'undo_window' THEN c3.ev END
                     ORDER BY c3.id)
      INTO v_cls_ids, v_cls_out, v_cls_own, v_cls_tgt, v_cls_rl, v_cls_by, v_cls_ev
      FROM c3;

    SELECT COALESCE(bool_or(u.o <> 'narrow'), false),
           array_agg(u.id ORDER BY u.id) FILTER (WHERE u.o = 'narrow')
      INTO v_bad, v_todo
      FROM unnest(v_cls_ids, v_cls_out) AS u(id, o);
    IF v_bad OR v_todo IS NULL THEN
        RETURN QUERY
            SELECT u.id, u.o, u.rl, u.b
              FROM unnest(v_cls_ids, v_cls_out, v_cls_rl, v_cls_by) AS u(id, o, rl, b)
             ORDER BY u.id;
        RETURN;
    END IF;

    -- The narrowed claims' evidence, and the edges on it that sit on their
    -- endpoint meet or are DECLARED, read before anything moves (section 2,
    -- WHAT MOVES).
    SELECT COALESCE(array_agg(ev.id ORDER BY ev.id), ARRAY[]::uuid[]) INTO v_evidence
      FROM public.evidence ev WHERE ev.claim_id = ANY(v_todo);
    SELECT COALESCE(array_agg(m.id), ARRAY[]::uuid[]) INTO v_at_meet
      FROM (
        SELECT e.id, e.visibility, e.owner_group_id, e.co_owner_group_id,
               e.declared_owner_group_id AS dg,
               COALESCE(s.v, 'public')::text AS sv,
               COALESCE(s.g, '00000000-0000-0000-0000-000000000000'::uuid) AS sg,
               COALESCE(t.v, 'public')::text AS tv,
               COALESCE(t.g, '00000000-0000-0000-0000-000000000000'::uuid) AS tg,
               CASE WHEN public.epigraph_edge_writer_scope(e.source_type, e.target_type)
                         AND EXISTS (SELECT 1 FROM public.groups wg WHERE wg.id = e.writer_group_id)
                    THEN e.writer_group_id END AS wg
          FROM public.edges e
          CROSS JOIN LATERAL public.epigraph_node_tenancy(e.source_id, e.source_type) s
          CROSS JOIN LATERAL public.epigraph_node_tenancy(e.target_id, e.target_type) t
         WHERE (e.source_type = 'evidence' AND e.source_id = ANY(v_evidence))
            OR (e.target_type = 'evidence' AND e.target_id = ANY(v_evidence))
      ) m
     WHERE m.dg IS NOT NULL
        OR (m.visibility::text, m.owner_group_id, m.co_owner_group_id) IS NOT DISTINCT FROM (
             CASE WHEN m.sv = 'public' AND m.tv = 'public' THEN 'public' ELSE 'group' END,
             CASE WHEN m.sv = 'public' AND m.tv = 'public'
                       THEN COALESCE(m.wg, '00000000-0000-0000-0000-000000000000'::uuid)
                  WHEN m.sv = 'public' THEN m.tg
                  ELSE m.sg END,
             CASE WHEN m.sv = 'group' AND m.tv = 'group' AND m.sg <> m.tg
                       THEN m.tg ELSE NULL END);

    PERFORM pg_catalog.set_config('search_path', 'public, pg_temp', true);  -- see 206's header
    -- THE narrowing statement. The propagation trigger narrows every derived
    -- row with it.
    IF p_to = 'group' THEN
        UPDATE public.claims c
           SET visibility = 'group', updated_at = now()
          FROM unnest(v_cls_ids, v_cls_out, v_cls_own) AS u(id, o, g)
         WHERE c.id = u.id AND u.o = 'narrow'
           AND c.visibility::text = 'public' AND c.owner_group_id = u.g;
    ELSE
        UPDATE public.claims c
           SET owner_group_id = v_home, updated_at = now()
          FROM unnest(v_cls_ids, v_cls_out, v_cls_own) AS u(id, o, g)
         WHERE c.id = u.id AND u.o = 'narrow'
           AND c.visibility::text = 'group' AND c.owner_group_id = u.g;
    END IF;
    GET DIAGNOSTICS v_moved = ROW_COUNT;
    IF v_moved <> cardinality(v_todo) THEN
        RAISE EXCEPTION 'VIS04: % of % claim(s) changed owner or visibility while narrow_claims '
                        'ran; nothing was changed, retry', cardinality(v_todo) - v_moved,
                        cardinality(v_todo) USING ERRCODE = '40001';
    END IF;

    -- The edges on the narrowed claims' evidence, re-met for the narrower
    -- tenancy: never widened (section 2, WHAT MOVES).
    IF cardinality(v_evidence) > 0 THEN
        WITH ep AS (
          SELECT e.id, e.visibility::text AS ev, e.owner_group_id AS eg,
                 e.co_owner_group_id AS eco,
                 e.declared_owner_group_id AS dg, e.declared_co_owner_group_id AS dco,
                 COALESCE(s.v, 'public')::text AS sv,
                 COALESCE(s.g, '00000000-0000-0000-0000-000000000000'::uuid) AS sg,
                 COALESCE(t.v, 'public')::text AS tv,
                 COALESCE(t.g, '00000000-0000-0000-0000-000000000000'::uuid) AS tg
            FROM public.edges e
            CROSS JOIN LATERAL public.epigraph_node_tenancy(e.source_id, e.source_type) s
            CROSS JOIN LATERAL public.epigraph_node_tenancy(e.target_id, e.target_type) t
           WHERE (e.source_type = 'evidence' AND e.source_id = ANY(v_evidence))
              OR (e.target_type = 'evidence' AND e.target_id = ANY(v_evidence))
           ORDER BY e.id
        ), meet AS (
          SELECT ep.id, ep.ev, ep.eg, ep.eco, ep.dg, ep.dco,
                 'group'::varchar(16) AS v,
                 CASE WHEN ep.sv = 'public' THEN ep.tg ELSE ep.sg END AS g,
                 CASE WHEN ep.sv = 'group' AND ep.tv = 'group' AND ep.sg <> ep.tg
                           THEN ep.tg ELSE NULL END AS co
            FROM ep
           WHERE NOT (ep.sv = 'public' AND ep.tv = 'public')
        ), decided AS (
          -- On its meet before (derived) or declared: the rule with its
          -- declaration. Off its meet and not declared: the rule with its
          -- CURRENT group tuple standing in for a declaration, so it is
          -- intersected with the meet, never widened to it.
          SELECT m.id, m.dg, d.v, d.g, d.co, d.unmet
            FROM meet m
            CROSS JOIN LATERAL public.epigraph_edge_declared_meet(
                 CASE WHEN m.id = ANY(v_at_meet) THEN m.dg
                      WHEN m.ev = 'group' THEN m.eg END,
                 CASE WHEN m.id = ANY(v_at_meet) THEN m.dco
                      WHEN m.ev = 'group' THEN m.eco END,
                 m.v, m.g, m.co) d
        ), upd AS (
          UPDATE public.edges e
             SET visibility = m.v, owner_group_id = m.g, co_owner_group_id = m.co
            FROM decided m
           WHERE m.id = e.id
             AND m.v = 'group'
             AND m.g IS NOT NULL
             AND (e.visibility, e.owner_group_id, e.co_owner_group_id)
                 IS DISTINCT FROM (m.v, m.g, m.co)
          RETURNING e.id
        )
        SELECT (SELECT count(*) FROM upd),
               (SELECT count(*) FROM decided h WHERE h.dg IS NOT NULL AND h.unmet)
          INTO v_ev_edges, v_decl_held;
    END IF;

    INSERT INTO public.security_events (event_type, agent_id, success, details)
    SELECT 'claim.narrowed', v_principal, true,
           jsonb_build_object(
             'claim_ids', to_jsonb(v_todo),
             'to', p_to,
             'from_group_ids', to_jsonb(ARRAY(SELECT DISTINCT u.g
                                               FROM unnest(v_cls_own) AS u(g) ORDER BY 1)),
             'to_group_ids', to_jsonb(ARRAY(SELECT DISTINCT u.g
                                             FROM unnest(v_cls_tgt) AS u(g) ORDER BY 1)),
             'readers_losing', (SELECT COALESCE(sum(u.rl), 0)
                                  FROM unnest(v_cls_rl) AS u(rl)),
             'admitted_no_reader_loses', (SELECT count(*) FROM unnest(v_cls_by) AS u(b)
                                           WHERE u.b = 'no_reader_loses'),
             'admitted_undo_window', (SELECT count(*) FROM unnest(v_cls_by) AS u(b)
                                       WHERE u.b = 'undo_window'),
             'undo_event_ids', to_jsonb(ARRAY(SELECT DISTINCT u.e FROM unnest(v_cls_ev) AS u(e)
                                               WHERE u.e IS NOT NULL ORDER BY 1)),
             'reason', p_reason,
             'evidence_edges_narrowed', v_ev_edges,
             'declared_evidence_edges_held', v_decl_held,
             'migration', 396,
             'session_user', session_user::text);
    PERFORM pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true);

    RETURN QUERY
        SELECT u.id, 'narrowed'::text, u.rl, u.b
          FROM unnest(v_cls_ids, v_cls_rl, v_cls_by) AS u(id, rl, b)
         ORDER BY u.id;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_narrow_claims(uuid[], text, text) FROM PUBLIC;

-- ===================================================================
-- OWNERSHIP AND GRANTS, guarded as every such block since 060 is.
-- ===================================================================
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_reads_group(uuid, uuid) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_narrowing_readers_losing(boolean, uuid, uuid) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_narrowing_built_on(uuid, uuid, timestamptz) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_narrow_claims(uuid[], text, text) '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 396 narrowing '
                     'definers stay owned by the migration runner.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_narrow_claims(uuid[], text, text) '
                'TO epigraph_app';
    END IF;
END $$;
