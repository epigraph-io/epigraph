-- 406: a group's paper row follows its claims when they are widened, and a
-- maintenance re-tenant narrows a paper only while no other group relies on it
-- (backlog 34864fb5, items 6 and 7 for papers).
--
-- ===================================================================
-- 0. WHY THIS FILE EXISTS
-- ===================================================================
--
-- 246 gave every `papers` row the tenancy of the ingest that wrote it and left
-- two follow-ups (its header, "NOT changed"; docs/tenancy/papers-tenancy-
-- followup.md section 7):
--
--   * NARROWING. 246's visibility guard lets a maintenance session re-tenant a
--     paper row to anything. Nothing stops an operator from privatizing a
--     public paper that other groups' claims, or other groups' edges, still
--     name: those readers would lose the document their claims cite.
--
-- ===================================================================
-- 1. WHAT THIS FILE DOES
-- ===================================================================
--
--   1. THE NARROWING GUARD (item 7). `papers_narrowing_guard`, BEFORE UPDATE
--      OF visibility, owner_group_id, refuses (42501, PTN01) a privileged
--      re-tenant that NARROWS a paper (public to a group, or one group's row
--      to another group) while anything outside the new owner group
--      references it: an edge incident to the paper whose other endpoint is a
--      claim, evidence row, workflow or paper NOT owned by the new owner group
--      (a world-owned public row is everyone's, so it counts), or an edge
--      incident to the paper that is itself owned or co-owned by a real group
--      other than the new owner. The count is
--      `epigraph_paper_foreign_references(paper, new_owner)`, a maintenance-
--      owned definer (so it counts every row whatever the session may read;
--      an invoker count under row security could under-count and admit), with
--      no application EXECUTE. An ordinary session is still refused by 246's
--      two guards, which this one leaves to them (it returns at once for a
--      session that is not a privileged writer, so 246's refusal text is the
--      one an application session sees). Agents, frames and the other
--      untenanted endpoints never count: they carry no group.
--
-- ===================================================================
-- 2. DEPLOY AND UNDO
-- ===================================================================
--
-- Apply as the maintenance role or a superuser, any time after 246; no binary
-- reads anything this file adds, so either deploy order works.
--
-- Undo: `docs/runbooks/406-undo.sql` drops the trigger and both functions.

SET LOCAL lock_timeout = '3s';

-- ===================================================================
-- 3. THE NARROWING GUARD (item 7)
-- ===================================================================

-- What still references `p_paper` from outside `p_owner`: the edges incident
-- to the paper (any relationship, in force or retracted, as either end) whose
-- other endpoint is a tenanted row (claim, evidence, workflow, another paper)
-- not owned by `p_owner`, or which are themselves owned or co-owned by a real
-- group other than `p_owner`. A definer, so row security never hides a
-- reference from the count (an invoker count would under-count and ADMIT).
CREATE OR REPLACE FUNCTION public.epigraph_paper_foreign_references(p_paper uuid, p_owner uuid)
RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    WITH inc AS (
        SELECT e.owner_group_id AS eg, e.co_owner_group_id AS eco,
               CASE WHEN e.source_type = 'paper' AND e.source_id = p_paper
                    THEN e.target_id ELSE e.source_id END AS other_id,
               CASE WHEN e.source_type = 'paper' AND e.source_id = p_paper
                    THEN e.target_type ELSE e.source_type END AS other_type
          FROM public.edges e
         WHERE (e.source_type = 'paper' AND e.source_id = p_paper)
            OR (e.target_type = 'paper' AND e.target_id = p_paper)
    )
    SELECT count(*)
      FROM inc i
      LEFT JOIN public.claims c    ON i.other_type = 'claim'    AND c.id = i.other_id
      LEFT JOIN public.evidence v  ON i.other_type = 'evidence' AND v.id = i.other_id
      LEFT JOIN public.workflows w ON i.other_type = 'workflow' AND w.id = i.other_id
      LEFT JOIN public.papers o    ON i.other_type = 'paper'    AND o.id = i.other_id
                                  AND o.id <> p_paper
     WHERE (i.eg IS NOT NULL
            AND i.eg <> p_owner
            AND i.eg NOT IN ('00000000-0000-0000-0000-000000000000'::uuid,
                             '00000000-0000-0000-0000-00000000dead'::uuid))
        OR (i.eco IS NOT NULL AND i.eco <> p_owner)
        OR COALESCE(c.owner_group_id, v.owner_group_id, w.owner_group_id, o.owner_group_id,
                    p_owner) <> p_owner
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_paper_foreign_references(uuid, uuid) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.epigraph_papers_narrowing_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_refs bigint;
BEGIN
    -- An ordinary session: 246's visibility and owner guards refuse it.
    IF NOT public.epigraph_session_is_privileged_writer() THEN
        RETURN NEW;
    END IF;
    -- Not a narrowing: the row ends public, or stays its own group's.
    IF NEW.visibility::text = 'public'
       OR (OLD.visibility::text = 'group' AND OLD.owner_group_id = NEW.owner_group_id) THEN
        RETURN NEW;
    END IF;
    v_refs := public.epigraph_paper_foreign_references(NEW.id, NEW.owner_group_id);
    IF v_refs > 0 THEN
        RAISE EXCEPTION 'PTN01: paper % is referenced by % edge(s) outside group %; a paper is '
                        'narrowed only while no other group''s claim or edge references it',
                        NEW.id, v_refs, NEW.owner_group_id
            USING ERRCODE = '42501',
                  HINT = 'Re-tenant or retract the referencing claims and edges first, or '
                         'leave the paper as it is.';
    END IF;
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_papers_narrowing_guard() FROM PUBLIC;

DROP TRIGGER IF EXISTS papers_narrowing_guard ON public.papers;
CREATE TRIGGER papers_narrowing_guard
    BEFORE UPDATE OF visibility, owner_group_id ON public.papers
    FOR EACH ROW
    WHEN (OLD.visibility IS DISTINCT FROM NEW.visibility
          OR OLD.owner_group_id IS DISTINCT FROM NEW.owner_group_id)
    EXECUTE FUNCTION public.epigraph_papers_narrowing_guard();

-- ===================================================================
-- 9. OWNERSHIP AND GRANTS
-- ===================================================================
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_paper_foreign_references(uuid, uuid) '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 406 definers '
                     'are owned by the migrating role.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'REVOKE EXECUTE ON FUNCTION public.epigraph_paper_foreign_references(uuid, '
                'uuid) FROM epigraph_app';
    END IF;
END $$;
