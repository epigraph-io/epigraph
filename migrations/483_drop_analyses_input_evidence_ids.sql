-- ===================================================================
-- 483: `analyses.input_evidence_ids` goes; an analysis's inputs are its
-- `evidence --interpreted_by--> analysis` edges and nothing else
-- (backlog 93184de6, ruling a67bf18d option b).
-- ===================================================================
--
-- The array (001) and the edges recorded the same thing twice. The code reads
-- and writes only the edges since the release before this file.
--
-- WHAT IT DOES: drops the column. No row is changed otherwise.
--
-- THE GUARD. It refuses (55000, nothing changed) while an array names an id
-- that exists, as evidence or as a claim, and no `interpreted_by` edge ties
-- that id to the analysis: the array would be the only record of that input.
--   * A retired edge (`valid_to` set) counts as the link: it still records the
--     input, and retiring it was somebody's act.
--   * The link may start from a claim. That input stays in the graph as its
--     edge, but the reads of an analysis's inputs (`input_evidence_ids`,
--     `input_evidence_count`) take evidence only, so they do not report it.
--   * An id that exists as neither names nothing an edge could start from. It
--     is dropped, and the number of them is reported.
-- To resolve a refusal, write the missing edge, or remove the id from the
-- array if it was never an input; then run this again.
--
-- BEFORE IT: save `id, input_evidence_ids` of every analysis whose array is not
-- empty to a private file. The undo does not bring the values back.
--
-- Run it as a superuser, or as a login that owns the table and is a member of
-- `epigraph_maintenance`: the four tables are under FORCEd row security, and a
-- role that cannot read every row would let the guard pass over a missing
-- link. Any other role is refused (42501).
--
-- LOCKS: ACCESS EXCLUSIVE on `analyses` from the guard to the commit, so no
-- analysis is filed in between. A lock not taken within 3 s aborts it with
-- nothing changed.
--
-- DEPLOY ORDER: at least one deploy AFTER the release that stopped using the
-- column. A binary from before that release names it in every statement that
-- files or reads an analysis, and each of those fails (42703) once it is gone.
-- That includes every installed `experiment` CLI (its `analyze`), which is not
-- a service and is updated on its own.
-- To go back to such a binary, run the undo first.
--
-- UNDO: `docs/runbooks/483-undo.sql` puts the column back, empty.
SET LOCAL lock_timeout = '3s';

DO $$
BEGIN
    -- What the tables' own policies ask before they show every row.
    IF NOT COALESCE((SELECT r.rolsuper OR r.rolbypassrls FROM pg_catalog.pg_roles r
                      WHERE r.rolname = current_user), false)
       AND NOT public.epigraph_bypass() THEN
        RAISE EXCEPTION '483: role % cannot read every row of analyses, evidence, claims and '
                        'edges, so the check for unlinked inputs could pass over one. Nothing '
                        'was changed. Run as a superuser or maintenance login.', current_user
            USING ERRCODE = '42501';
    END IF;
END $$;

LOCK TABLE public.analyses IN ACCESS EXCLUSIVE MODE;

DO $$
DECLARE
    v_unlinked bigint;
    v_first    text;
    v_dangling bigint;
BEGIN
    WITH named AS (
        SELECT DISTINCT a.id AS analysis, r.id AS input
          FROM public.analyses a CROSS JOIN LATERAL unnest(a.input_evidence_ids) AS r(id)
         WHERE r.id IS NOT NULL
    ), judged AS (
        SELECT n.analysis, n.input,
               EXISTS (SELECT 1 FROM public.evidence e WHERE e.id = n.input)
               OR EXISTS (SELECT 1 FROM public.claims c WHERE c.id = n.input) AS present,
               EXISTS (SELECT 1 FROM public.edges l
                        WHERE l.source_id = n.input
                          AND l.target_id = n.analysis
                          AND l.target_type = 'analysis'
                          AND l.relationship = 'interpreted_by') AS linked
          FROM named n
    )
    SELECT count(*) FILTER (WHERE j.present AND NOT j.linked),
           (array_agg(j.input || ' of analysis ' || j.analysis ORDER BY j.analysis, j.input)
                FILTER (WHERE j.present AND NOT j.linked))[1],
           count(*) FILTER (WHERE NOT j.present AND NOT j.linked)
      INTO v_unlinked, v_first, v_dangling
      FROM judged j;
    IF v_unlinked > 0 THEN
        RAISE EXCEPTION '483: % input(s) named in analyses.input_evidence_ids exist but have no '
                        'interpreted_by edge onto their analysis (the first: %). Nothing was '
                        'changed.', v_unlinked, v_first
            USING ERRCODE = '55000',
                  HINT = 'Write each missing interpreted_by edge, or remove the id from the '
                         'array if it was never an input, then run 483 again.';
    END IF;
    RAISE NOTICE '483: % reference(s) to ids that no longer exist go with the column', v_dangling;
END $$;

ALTER TABLE public.analyses DROP COLUMN input_evidence_ids;
