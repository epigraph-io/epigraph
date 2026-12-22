-- 450: an edge event is shown only to a reader of its edge, and a private
-- declaration on an edge is always recorded and never widened
-- (no backlog item: both gaps are described in PR #1408).
--
-- ===================================================================
-- 1. THE EVENT LOG (section A)
-- ===================================================================
--
-- `EventRepository::list_query` hides an event whose payload names a CLAIM the
-- viewer cannot read, through 086's `epigraph_claim_tenancy_by_ids`. It never
-- asked about an EDGE, so an `edge.*` event about a private edge with no claim
-- end was returned to every reader. NEW
-- `epigraph_edge_tenancy_by_ids(uuid[])` is 086's function for `edges`: the
-- tenancy label (id, visibility, owner, co-owner) of caller-named edge ids,
-- never content. The filter itself is in the binary, over this output, with
-- the viewer's own edge predicate (072: a co-owned edge is read by a member of
-- BOTH groups).
--
-- A definer because the event readers run on connections nothing stamps, and
-- `edges` is under FORCEd row security: read directly, a hidden edge and a
-- missing one are the same empty answer. EXECUTE is the application role's
-- only (REVOKEd from PUBLIC), and it is a STABLE sql body on
-- `pg_catalog, pg_temp`.
--
-- DEPLOY ORDER: migrate BEFORE rolling out a binary built with 450. Its event
-- list calls this function unconditionally and answers an error (42883), never
-- an unfiltered page, on a database without it.
--
SET LOCAL lock_timeout = '3s';

-- ===================================================================
-- A. THE TENANCY LABEL OF CALLER-NAMED EDGES
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_edge_tenancy_by_ids(p_ids uuid[])
RETURNS TABLE (id uuid, visibility text, owner_group_id uuid, co_owner_group_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER ROWS 1
SET search_path = pg_catalog, pg_temp AS $$
    SELECT e.id, e.visibility::text, e.owner_group_id, e.co_owner_group_id
      FROM public.edges e
     WHERE e.id = ANY(p_ids)
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_edge_tenancy_by_ids(uuid[]) FROM PUBLIC;

COMMENT ON FUNCTION public.epigraph_edge_tenancy_by_ids(uuid[]) IS
    'Migration 450: the tenancy label (id, visibility, owner_group_id, co_owner_group_id) of '
    'caller-named edge ids. Never content. Backs EventRepository::list_query and '
    'EdgeRepository::hidden_edge_ids, whose difference between "exists" and "readable" is '
    'uninformative when both arms are filtered by the same row policy (086''s reason). Owner '
    'must satisfy epigraph_definer_bypass().';

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_edge_tenancy_by_ids(uuid[]) '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; '
                     'epigraph_edge_tenancy_by_ids stays owned by the migration runner.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_edge_tenancy_by_ids(uuid[]) '
                'TO epigraph_app';
    END IF;
END $$;
