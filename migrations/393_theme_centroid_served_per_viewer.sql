-- 393: a theme's centroid, and every similarity or routing derived from it,
-- is served per viewer (backlog 408e1f7a).
--
-- ===================================================================
-- 1. WHY
--
-- `claim_themes.centroid` is a mean over a theme's member embeddings, and
-- theme membership is assigned corpus-wide (`assign_unthemed_batch` gives a
-- private claim a theme_id like any other). So a theme whose members are
-- mostly another team's private claims has a centroid that mostly encodes
-- those claims. Migration 069 registers `claim_themes` as tenancy_exempt with
-- the residual "a centroid computed over a mixed public/private set reveals
-- topical adjacency" and `reviewed_by = 'PENDING'`: no control was in place.
--
-- The application reads that ranked themes by centroid had three shapes:
--   * MCP `recall`'s theme leg (route auto / hierarchical) shortlisted every
--     theme with at least ONE member the caller reads, so one public member
--     in a theme of a hundred private ones put the private centroid in charge
--     of the caller's routing (and named the theme in `theme_leg.themes`);
--   * MCP `recall_with_context diverse=true` and REST
--     `/api/v1/search/semantic?diverse=true` shortlisted EVERY theme row,
--     including a theme made only of private claims the caller cannot read;
--   * REST `/api/v1/themes/split-candidates` and `/distant-claims` (scope
--     `claims:read`, caller-chosen thresholds) returned the distance from
--     the caller's readable members to the centroid of any theme it read one
--     member of, so a caller reading one public member of a mostly-private
--     theme could be told, or bisect, that member's distance to it;
--   * `corpus_scope.themes_total` counted every theme row (fixed in Rust, no
--     schema change; recorded here because it is the same residual).
--
-- The rule this file supports (owner decision for backlog 408e1f7a): a
-- caller is served a theme's centroid, or anything ranked by it, only when
-- the caller can read at least one of the theme's current members AND at
-- least half of them. Counts are over the members the caller can read.
--
-- ===================================================================
-- 2. WHY A DEFINER
--
-- "At least half" needs the theme's TOTAL current member count, and on the
-- application login row security hides every member the caller cannot read,
-- so no statement the caller runs can count them. The stored
-- `claim_themes.claim_count` is not a substitute: the assignment writers do
-- not maintain it, and serving it is the cardinality oracle backlog 06f5c5b2
-- removed. So the comparison is made inside a SECURITY DEFINER that answers
-- one bit and never the total.
--
-- ===================================================================
-- 3. THE FUNCTION
--
-- `public.epigraph_theme_centroid_servable(p_theme uuid, p_bypass boolean,
-- p_groups uuid[]) RETURNS boolean`: SECURITY DEFINER, owned by
-- `epigraph_maintenance` (whose frame passes every tenancy policy through
-- `epigraph_definer_bypass()`), STABLE, path `pg_catalog, pg_temp`, every
-- name schema-qualified.
--
-- It counts the current members of `p_theme` (`claims.theme_id = p_theme AND
-- is_current`) and the subset READABLE by the caller, and returns
-- `readable > 0 AND 2 * readable >= total`. "Readable" is the caller's
-- in-query viewer predicate INTERSECTED with what the session itself may read
-- under 077's `claims_tenancy` and 126's `claims_elevated_read`:
--   * `visibility = 'public'`; or
--   * `p_bypass` (the viewer's `bypass_bind()`), honoured only when the
--     SESSION is maintenance (`epigraph_bypass()`) or elevated
--     (`epigraph_is_elevated()`); or
--   * `owner_group_id = ANY (p_groups)` (the viewer's `group_bind()`),
--     honoured only for a group the session itself reads
--     (`epigraph_session_groups()`), or on a maintenance or elevated session.
-- So the arguments can only NARROW what the stamped session reads: an
-- application connection that names a group it is not stamped with, or
-- claims bypass, is answered as if it had not. The arguments exist so the
-- answer agrees with the in-query viewer on a maintenance or superuser
-- connection serving a scoped viewer, where the session alone would count
-- every member as readable.
--
-- WHAT IT REVEALS. One bit per theme, to a caller who already knows how many
-- of the theme's members it reads (`list_themes`' `member_count`): whether
-- the members it cannot read are no more numerous than the ones it can.
-- Never the total, an id, an owner or any content. The bit is inherent to
-- the half rule, and a patient caller CAN turn it into the hidden count: the
-- nightly theme job assigns every unthemed embedded claim to its nearest
-- theme, the caller's own public claims included, and a caller can retire
-- and restore its own claims (marking and unmarking a duplicate), which moves
-- them in and out of the current-member count. So a caller that seeds k
-- public claims near a theme's topic, waits for the night's assignment, then
-- retires them one at a time learns the exact number of hidden members from
-- the step at which the theme leaves its shortlist; with enough seeded
-- claims it can also lift a mostly-private theme over half and be served its
-- centroid. Each step costs a night or a visible write under the caller's
-- own identity. Closing it needs membership that is not assigned
-- corpus-wide (the clustering residual below), not a different bit.
--
-- EXECUTE: revoked from PUBLIC; granted to `epigraph_app`, which runs the
-- theme reads (role-guarded like 379). A superuser connection needs no grant.
-- REGISTERED in `crates/epigraph-cli/src/bin/tenancy_backfill.rs`
-- `DEFERRED_DEFINER_FUNCTIONS` and `OPERATOR_FUNCTION_GRANTS` at 393.
--
-- ===================================================================
-- 4. THE tenancy_exempt ROW
--
-- 069's `claim_themes` row is updated from `PENDING` to the control it now
-- has, with the residual that is left stated. The table keeps its exemption:
-- it still carries no tenancy columns, because a theme spans tenants by
-- construction. Every `claims:read` route that measures against a theme
-- centroid applies the half test (split and distant candidates in their
-- HAVING clause, the shortlists through `find_similar_visible_themes_at_dim`).
-- NOT covered, and named in the residual: `/api/v1/themes/reassign`'s
-- claim-to-centroid distance, which needs `claims:admin`. Out of this
-- table's scope: `/api/v1/clusters/boundary-claims` serves a stored distance
-- to a k-means cluster centroid (`claim_clusters`), not a `claim_themes`
-- centroid; that table's own aggregate residual is separate.
--
-- ===================================================================
-- 5. DEPLOY ORDER AND UNDO
--
-- Apply BEFORE the API / MCP build that calls the function: without it every
-- theme-leg and diverse shortlist read errors (42883). The theme leg is
-- savepointed and serves the similarity page with a warning; a diverse
-- request fails. An older build ignores it.
--
-- UNDO, only AFTER rolling the API / MCP back to a build that does not call
-- it: `docs/runbooks/393-undo.sql`. Undoing re-opens section 1's residual and
-- restores the row's `PENDING`.
SET LOCAL lock_timeout = '3s';

CREATE OR REPLACE FUNCTION public.epigraph_theme_centroid_servable(
    p_theme uuid,
    p_bypass boolean,
    p_groups uuid[])
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    WITH s AS (
        SELECT (public.epigraph_bypass() OR public.epigraph_is_elevated()) AS wide,
               public.epigraph_session_groups() AS groups
    ), m AS (
        SELECT pg_catalog.count(*) AS total,
               pg_catalog.count(*) FILTER (
                   WHERE c.visibility = 'public'
                      OR (COALESCE(p_bypass, false) AND s.wide)
                      OR (c.owner_group_id = ANY (COALESCE(p_groups, ARRAY[]::uuid[]))
                          AND (s.wide OR c.owner_group_id = ANY (s.groups)))) AS readable
          FROM public.claims c
          CROSS JOIN s
         WHERE c.theme_id = p_theme
           AND c.is_current
    )
    SELECT m.readable > 0 AND 2 * m.readable >= m.total FROM m
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_theme_centroid_servable(uuid, boolean, uuid[])
    FROM PUBLIC;

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_theme_centroid_servable(uuid, boolean, uuid[]) '
                'OWNER TO epigraph_maintenance';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION '
                'public.epigraph_theme_centroid_servable(uuid, boolean, uuid[]) '
                'TO epigraph_app';
    END IF;
END $$;

UPDATE public.tenancy_exempt SET
    residual = 'Served per viewer since migration 393. Every theme read counts only the '
               'members the caller can read, lists a theme only when it can read at least '
               'one, and serves a centroid or anything ranked or measured by one (the recall '
               'theme leg, diverse retrieval, split and distant candidates) only when it can '
               'read at least half of the current members '
               '(public.epigraph_theme_centroid_servable, one bit per theme). STILL LEARNED: '
               'that bit, which a caller can turn into the hidden member count, and can push '
               'over half, by seeding its own public claims for the nightly assignment and '
               'retiring and restoring them; a centroid served to a caller who reads half or '
               'more still averages over the members it cannot read; labels and descriptions '
               'are stored as generated and are not narrowed; membership is assigned '
               'corpus-wide; the claims:admin reassignment read measures a claim against a '
               'centroid without the half test. The table carries no tenancy columns because '
               'a theme spans tenants by construction.',
    reviewed_by = 'migration 393 (backlog 408e1f7a)',
    reviewed_at = now()
 WHERE table_name = 'claim_themes';
