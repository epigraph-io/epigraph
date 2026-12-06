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
--   * WIDENING. `epigraph_publicize_claims` / `epigraph_share_claims_with_team`
--     move claims, never the group paper that asserts them. Once every claim
--     of a private document is public, its paper row (title, key, authors,
--     ingest stamps) stays the group's, and so do its `asserts` edges onto the
--     now-public claims: a reader of the claims cannot see which document
--     they came from.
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
--      to another group) while anything outside the new owner group relies
--      on it: an edge incident to the paper whose other endpoint is a
--      tenanted row (claim, evidence row, workflow, other paper, frame,
--      context, perspective or community) that is PUBLIC, whoever owns it
--      (its public readers would lose the document it names), or is owned
--      by a group other than the new owner; or an edge incident to the paper
--      that is itself owned or co-owned by a real group other than the new
--      owner. The count is `epigraph_paper_foreign_references(paper,
--      new_owner)`, a maintenance-owned definer (so it counts every row
--      whatever the session may read; an invoker count under row security
--      could under-count and admit), with no application EXECUTE. An
--      ordinary session is still refused by 246's two guards, which this one
--      leaves to them (it returns at once for a session that is not a
--      privileged writer, so 246's refusal text is the one an application
--      session sees). Agents and the other untenanted endpoints never count:
--      they carry no group. A world-owned edge does not count by itself: it
--      is re-met with the paper (item 1b), and what its other end is counts.
--   1b. THE EDGES FOLLOW (item 7). `papers_edges_follow_tenancy`, AFTER
--      UPDATE OF visibility, owner_group_id, re-meets every edge incident to
--      the re-tenanted paper by 368's rule (`epigraph_paper_edges_follow`):
--      it narrows or moves an edge to its endpoints' group meet (a declared
--      edge to `epigraph_edge_declared_meet`) and never makes one public. So
--      an admitted narrowing leaves no public edge naming a private paper.
--   2. THE WIDENING (item 6). `epigraph_widen_act_papers` (section 4), called
--      once by each act after its claims moved: a GROUP paper of the groups
--      the act moved claims out of, which names one of the act's claims,
--      widens only when nothing it references stays narrower than the target
--      (every claim, evidence row, workflow or paper at the far end of its
--      edges is public, or for a share the team's). Then, when the target
--      scope holds no row of its document key, the row is re-tenanted in
--      place (publicize: public, owner kept; share: owner the team) and the
--      edges on it are re-met with the acts' own rule. When the target scope
--      already holds a row of the key (exact `doi`, the key 246's unique
--      index uses), the paper is MERGED into it: every edge naming it (any
--      relationship, either end, in force or retracted) is re-pointed to the
--      survivor under the ingest declaration (markers kept) and re-met; a
--      moved edge that now states, in force, a fact the survivor already
--      held (same ends, relationship, ingest principal and tenancy) is
--      closed; each principal's 366 ingest record is copied onto the
--      survivor unless it has one; the merged row is retired under the key
--      `urn:epigraph:merged:<id>` through 376's audited
--      `epigraph_correct_paper_doi` (not deleted); and one `paper_merges`
--      row (section 4a) records it all, the metadata disagreements
--      included. Kept instead: a licensed row (`licensed`, 255's rule) and a
--      row with an edge to the survivor (`edge_to_target`). Corroboration
--      counts the document once: every ingest record now names the
--      survivor. A paper with a claim
--      still private stays private: publicizing part of a confidential
--      document does not publish its title. One `paper.widened` security
--      event per act names what was widened and what was kept, and why.
--   3. The two acts re-stated (section 5): 370's bodies plus one statement
--      each, the call of section 4. The outcomes they return are unchanged;
--      an act whose claims no group paper names writes nothing more.
--   4. THE REDIRECT AND THE REVERT (section 6).
--      `epigraph_paper_merged_into(paper)` (application EXECUTE) resolves a
--      merged paper's old id to its survivor, for a session that may read
--      both rows (else NULL, as for a paper never merged).
--      `epigraph_revert_paper_merge(merge, reason)` (maintenance only)
--      undoes one merge: the old key, every recorded edge still where the
--      merge put it, every closed edge still holding the window it set; the
--      record stamped reverted; a `paper.merge_reverted` event.
--
-- ===================================================================
-- 2. DEPLOY AND UNDO
-- ===================================================================
--
-- Apply as the maintenance role or a superuser. No binary reads anything this
-- file adds and the acts keep their signatures and outcomes, so either deploy
-- order works.
--
-- PRECONDITION: the two acts must hold 370's bodies (md5 of `prosrc` below);
-- the guard refuses (55000) a re-statement that landed between, rather than
-- silently reverting it.
--
-- Undo: `docs/runbooks/406-undo.sql` restores 370's two acts and drops
-- everything this file adds; it refuses while a merge is not reverted
-- (`epigraph_revert_paper_merge` first). A paper widened in place stays as
-- it is: its claims are public (or the team's) too.
--
-- NOT changed (follow-ups of 34864fb5): author agents (non-principal
-- identity nodes) carry no tenancy yet, so no author merge; the redirect is
-- not yet followed by the reads that take a paper id (countersign,
-- neighbourhood); an in-window `narrow_claims` does not re-narrow a paper
-- its publicize widened or merged; a legacy public row stored under another
-- spelling of the key is not a merge target (merge-papers folds those).

SET LOCAL lock_timeout = '3s';

-- GUARD: re-state only the bodies this file was written against (370's)
DO $$
DECLARE v_pub text; v_share text;
BEGIN
    SELECT md5(p.prosrc) INTO v_pub FROM pg_catalog.pg_proc p
     WHERE p.oid = 'public.epigraph_publicize_claims(uuid[], text)'::regprocedure;
    SELECT md5(p.prosrc) INTO v_share FROM pg_catalog.pg_proc p
     WHERE p.oid = 'public.epigraph_share_claims_with_team(uuid[], uuid, text)'::regprocedure;
    IF v_pub IS DISTINCT FROM 'deba7e2e4683b737c5a6f21ce3a4bb72'
       OR v_share IS DISTINCT FROM '70f96cfc841096456e53dc6b42939d7f' THEN
        RAISE EXCEPTION '406: epigraph_publicize_claims (prosrc md5 %) or '
                        'epigraph_share_claims_with_team (prosrc md5 %) is not the body 406 '
                        'builds on (370''s). A migration before 406 re-stated it; re-stating '
                        'it here would revert that change. Re-state the MERGED body in the '
                        'later migration', v_pub, v_share
              USING ERRCODE = '55000';
    END IF;
END $$;

-- ===================================================================
-- 3. THE NARROWING GUARD (item 7)
-- ===================================================================

-- What still relies on `p_paper` from outside `p_owner`: the edges incident
-- to the paper (any relationship, in force or retracted, as either end) whose
-- other endpoint is a tenanted row (claim, evidence, workflow, another paper,
-- frame, context, perspective, community) that is PUBLIC (its public readers
-- would lose the document it names, whoever owns it) or not owned by
-- `p_owner`, or which are themselves owned or co-owned by a real group other
-- than `p_owner`. A definer, so row security never hides a reference from
-- the count (an invoker count would under-count and ADMIT).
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
      LEFT JOIN public.claims c       ON i.other_type = 'claim'       AND c.id = i.other_id
      LEFT JOIN public.evidence v     ON i.other_type = 'evidence'    AND v.id = i.other_id
      LEFT JOIN public.workflows w    ON i.other_type = 'workflow'    AND w.id = i.other_id
      LEFT JOIN public.papers o       ON i.other_type = 'paper'       AND o.id = i.other_id
                                     AND o.id <> p_paper
      LEFT JOIN public.frames f       ON i.other_type = 'frame'       AND f.id = i.other_id
      LEFT JOIN public.contexts x     ON i.other_type = 'context'     AND x.id = i.other_id
      LEFT JOIN public.perspectives p ON i.other_type = 'perspective' AND p.id = i.other_id
      LEFT JOIN public.communities m  ON i.other_type = 'community'   AND m.id = i.other_id
      CROSS JOIN LATERAL (
          SELECT COALESCE(c.visibility, v.visibility, w.visibility, o.visibility,
                          f.visibility, x.visibility, p.visibility, m.visibility)::text AS ov,
                 COALESCE(c.owner_group_id, v.owner_group_id, w.owner_group_id,
                          o.owner_group_id, f.owner_group_id, x.owner_group_id,
                          p.owner_group_id, m.owner_group_id) AS og) t
     WHERE (i.eg IS NOT NULL
            AND i.eg <> p_owner
            AND i.eg NOT IN ('00000000-0000-0000-0000-000000000000'::uuid,
                             '00000000-0000-0000-0000-00000000dead'::uuid))
        OR (i.eco IS NOT NULL AND i.eco <> p_owner)
        OR t.ov = 'public'
        OR (t.ov IS NOT NULL AND t.og IS DISTINCT FROM p_owner)
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_paper_foreign_references(uuid, uuid) FROM PUBLIC;

-- A widening act's own re-tenant (section 4) names itself to the guard: the
-- value of `epigraph.paper_widening_act` must be THIS transaction's id and
-- the row's id (`<xact>:<paper id>`), set by `epigraph_widen_act_papers`
-- around its one UPDATE (368's `workflow_edges_remeet_xact` shape). A
-- constant such as `on`, a session- or role-level SET, or a value naming
-- another transaction or another paper matches nothing, so the guard is not
-- switched off by a setting that outlives the act or names a different row.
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
    -- A share's in-place move of the group's row to the team (section 4):
    -- the edges on it still carry the old group until the follow trigger
    -- and the act re-meet them, so their stale owner must not refuse it.
    IF COALESCE(pg_catalog.current_setting('epigraph.paper_widening_act', true)
                    = pg_catalog.pg_current_xact_id()::text || ':' || NEW.id::text,
                false) THEN
        RETURN NEW;
    END IF;
    v_refs := public.epigraph_paper_foreign_references(NEW.id, NEW.owner_group_id);
    IF v_refs > 0 THEN
        RAISE EXCEPTION 'PTN01: paper % is referenced by % edge(s) outside group % or by a '
                        'public row; a paper is narrowed only while nothing outside its new '
                        'owner group relies on it',
                        NEW.id, v_refs, NEW.owner_group_id
            USING ERRCODE = '42501',
                  HINT = 'Re-tenant or retract the referencing rows and edges first, or '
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
-- 3b. THE EDGES FOLLOW A RE-TENANTED PAPER (item 7)
-- ===================================================================
-- 368's `epigraph_workflow_edges_follow`, keyed on a `paper` endpoint: every
-- edge with the changed row as its source or target is re-met, each endpoint
-- read from its own row (claims, evidence, workflows, papers and the four
-- registries; any other type is ('public', world)), the meet 072's three
-- CASEs, a DECLARED edge (260) through `epigraph_edge_declared_meet` (284),
-- and an edge written only when the meet is `group` and its triple differs.
-- So it narrows and moves, and never makes an edge public: the widening acts
-- widen a paper's edges themselves (section 4, step (e)). Without it an
-- admitted narrowing left a public edge naming a now-private paper (its id
-- and the relationship readable by everyone), wider than the meet of its
-- ends. Refuses to run RLS-filtered (42501), as 368's.
--
-- Named outside the `%_inherit_tenancy` pattern: that pattern's count is a
-- locked decision (D1), so the boot armed-check does not cover this trigger.
-- No opt-out: no tool re-meets a paper's edges itself.
CREATE OR REPLACE FUNCTION public.epigraph_paper_edges_follow()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT public.epigraph_definer_bypass() THEN
        RAISE EXCEPTION 'epigraph tenancy: a paper''s edge re-meet requires a '
                        'maintenance-role owner; refusing to run RLS-filtered'
              USING ERRCODE = '42501';
    END IF;
    UPDATE public.edges e
       SET owner_group_id    = m.g,
           visibility        = m.v,
           co_owner_group_id = m.co
      FROM (
        SELECT mm.id, d.g, mm.v, d.co
          FROM (
        SELECT DISTINCT e2.id, e2.dg, e2.dco,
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
          FROM (SELECT x.id, x.source_id, x.source_type, x.target_id, x.target_type,
                       x.declared_owner_group_id AS dg, x.declared_co_owner_group_id AS dco
                  FROM public.edges x
                 WHERE x.source_id = NEW.id AND x.source_type = 'paper'
                UNION
                SELECT x.id, x.source_id, x.source_type, x.target_id, x.target_type,
                       x.declared_owner_group_id AS dg, x.declared_co_owner_group_id AS dco
                  FROM public.edges x
                 WHERE x.target_id = NEW.id AND x.target_type = 'paper') e2
          LEFT JOIN public.claims   sc ON e2.source_type = 'claim'    AND sc.id = e2.source_id
          LEFT JOIN public.evidence se ON e2.source_type = 'evidence' AND se.id = e2.source_id
          LEFT JOIN public.workflows sw ON e2.source_type = 'workflow' AND sw.id = e2.source_id
          LEFT JOIN public.papers    sa ON e2.source_type = 'paper'    AND sa.id = e2.source_id
          LEFT JOIN public.frames       sf ON e2.source_type = 'frame'       AND sf.id = e2.source_id
          LEFT JOIN public.contexts     sx ON e2.source_type = 'context'     AND sx.id = e2.source_id
          LEFT JOIN public.perspectives sp ON e2.source_type = 'perspective' AND sp.id = e2.source_id
          LEFT JOIN public.communities  sm ON e2.source_type = 'community'   AND sm.id = e2.source_id
          LEFT JOIN public.claims   tc ON e2.target_type = 'claim'    AND tc.id = e2.target_id
          LEFT JOIN public.evidence te ON e2.target_type = 'evidence' AND te.id = e2.target_id
          LEFT JOIN public.workflows tw ON e2.target_type = 'workflow' AND tw.id = e2.target_id
          LEFT JOIN public.papers    ta ON e2.target_type = 'paper'    AND ta.id = e2.target_id
          LEFT JOIN public.frames       tf ON e2.target_type = 'frame'       AND tf.id = e2.target_id
          LEFT JOIN public.contexts     tx ON e2.target_type = 'context'     AND tx.id = e2.target_id
          LEFT JOIN public.perspectives tp ON e2.target_type = 'perspective' AND tp.id = e2.target_id
          LEFT JOIN public.communities  tm ON e2.target_type = 'community'   AND tm.id = e2.target_id
          CROSS JOIN LATERAL (
            SELECT COALESCE(sc.owner_group_id, se.owner_group_id, sw.owner_group_id,
                            sa.owner_group_id, sf.owner_group_id, sx.owner_group_id, sp.owner_group_id,
                            sm.owner_group_id,
                            '00000000-0000-0000-0000-000000000000'::uuid) AS g,
                   COALESCE(sc.visibility, se.visibility, sw.visibility,
                            sa.visibility, sf.visibility, sx.visibility, sp.visibility, sm.visibility,
                            'public'::character varying(16)) AS v) s
          CROSS JOIN LATERAL (
            SELECT COALESCE(tc.owner_group_id, te.owner_group_id, tw.owner_group_id,
                            ta.owner_group_id, tf.owner_group_id, tx.owner_group_id, tp.owner_group_id,
                            tm.owner_group_id,
                            '00000000-0000-0000-0000-000000000000'::uuid) AS g,
                   COALESCE(tc.visibility, te.visibility, tw.visibility,
                            ta.visibility, tf.visibility, tx.visibility, tp.visibility, tm.visibility,
                            'public'::character varying(16)) AS v) t
          ) mm
          CROSS JOIN LATERAL public.epigraph_edge_declared_meet(mm.dg, mm.dco, mm.v, mm.g, mm.co) d
      ) m
     WHERE e.id = m.id
       AND m.g IS NOT NULL
       AND m.v = 'group'
       AND (e.owner_group_id, e.visibility, e.co_owner_group_id)
           IS DISTINCT FROM (m.g, m.v, m.co);
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_paper_edges_follow() FROM PUBLIC;

DROP TRIGGER IF EXISTS papers_edges_follow_tenancy ON public.papers;
CREATE TRIGGER papers_edges_follow_tenancy
    AFTER UPDATE OF owner_group_id, visibility ON public.papers
    FOR EACH ROW
    WHEN ((OLD.owner_group_id, OLD.visibility)
          IS DISTINCT FROM (NEW.owner_group_id, NEW.visibility))
    EXECUTE FUNCTION public.epigraph_paper_edges_follow();

-- ===================================================================
-- 4a. THE MERGE RECORD: audit, revert record and redirect
-- ===================================================================
-- One row per merge of a group's paper into the target scope's row of its
-- document key (section 4, (b')). It is the audit (who, which act, why), the
-- revert record (every re-pointed edge and which end moved, every edge closed
-- with its prior window, every ingest record copied, the key the merged row
-- had) and the redirect (`merged_into`, read by section 6's reader while the
-- merge is not reverted). Disagreements of the two rows' metadata are kept
-- here, against the survivor, and never written onto it.
--
-- Operator state, like 376's correction audit: no row security, no tenancy
-- columns, no `claim_id` (so not in `tenancy_coverage.rs`'s protected set),
-- no privilege for PUBLIC or the application role; SELECT, INSERT and UPDATE
-- (the revert's stamp) for the maintenance role and its definers.
CREATE TABLE public.paper_merges (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    act                 text NOT NULL
        CONSTRAINT paper_merges_act_check CHECK (act IN ('publicize', 'share')),
    merged_paper_id     uuid NOT NULL REFERENCES public.papers (id) ON DELETE RESTRICT,
    merged_into         uuid NOT NULL REFERENCES public.papers (id) ON DELETE RESTRICT,
    old_doi             text NOT NULL,
    retired_doi         text NOT NULL,
    from_group_id       uuid NOT NULL,
    to_group_id         uuid,
    principal_id        uuid,
    reason              text NOT NULL,
    moved_edges         jsonb NOT NULL,
    closed_edges        jsonb NOT NULL,
    records_copied      uuid[] NOT NULL,
    disagreements       jsonb NOT NULL,
    correction_audit_id uuid NOT NULL,
    unresolved_mark     jsonb,
    merged_at           timestamptz NOT NULL DEFAULT now(),
    actor               text NOT NULL DEFAULT session_user,
    reverted_at         timestamptz,
    reverted_by         text,
    revert_reason       text,
    revert_report       jsonb,
    CONSTRAINT paper_merges_not_self CHECK (merged_paper_id <> merged_into)
);
COMMENT ON TABLE public.paper_merges IS
    'Migration 406: one row per merge of a group paper into the target scope''s row of its '
    'document key by epigraph_publicize_claims / epigraph_share_claims_with_team: the audit, '
    'the revert record (epigraph_revert_paper_merge) and the redirect '
    '(epigraph_paper_merged_into). Maintenance and its definers only.';
CREATE UNIQUE INDEX paper_merges_live_merged
    ON public.paper_merges (merged_paper_id) WHERE reverted_at IS NULL;
CREATE INDEX paper_merges_merged_into ON public.paper_merges (merged_into);

REVOKE ALL ON public.paper_merges FROM PUBLIC;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'REVOKE ALL ON public.paper_merges FROM epigraph_app';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'GRANT SELECT, INSERT, UPDATE ON public.paper_merges TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; paper_merges is '
                     'readable by its owner only.';
    END IF;
END $$;

-- ===================================================================
-- 4. THE WIDENING (item 6): a group's paper follows its claims
-- ===================================================================

-- Called by the two widening acts (section 5), inside their transaction and
-- after their claims moved, with the act's claims, the groups they moved out
-- of, and the target (NULL: public; else the team). No application EXECUTE:
-- only the acts' maintenance-owned frames call it.
--
-- A paper is a candidate when it is a GROUP row owned by one of `p_from` and
-- names one of `p_claims` (an edge from the paper onto the claim: its
-- `asserts` and `ingested_claim` rows). A candidate WIDENS only when nothing
-- it references stays narrower than the target scope: every claim, evidence
-- row, workflow or other paper at the far end of an edge incident to it is
-- public, or (share) owned by the target team. A document with claims still
-- private keeps its row private, so publicizing part of a confidential
-- document never publishes its title (papers-tenancy-followup.md section 4:
-- "when every claim a paper asserts has been published").
--
-- A widening candidate whose document key has NO row in the target scope is
-- re-tenanted in place (publicize: visibility public, owner kept, as the
-- claims; share: owner the team), under the transaction-local declaration
-- `epigraph.paper_widening_act`, set to `<xact>:<paper id>` for this one
-- statement, which the narrowing guard (section 3) honours (a share moves a
-- group row to another group, which the guard would otherwise check against
-- edges not yet re-met). The follow trigger (section 3b) re-meets the
-- paper's edges to their group meet as the row moves; then the edges
-- incident to the paper that sat on their endpoint meet, or carry a
-- declaration, are re-met with the acts' own rule (206/284: the meet, the
-- writer-scope arm for a both-public edge, `epigraph_edge_declared_meet` for
-- a declared one), which is what widens a publicized paper's edges. On a
-- share the trigger has already met most of them, so the event's
-- `edges_rewritten` counts only what step (e) still changed.
--
-- With a row of the key already in the target scope the candidate is MERGED
-- into it instead (section 1, item 2; the record is section 4a's).
--
-- One `paper.widened` security event per act that had a candidate, naming
-- every paper widened, merged and kept, with why.
CREATE OR REPLACE FUNCTION public.epigraph_widen_act_papers(
    p_claims uuid[], p_from uuid[], p_to_group uuid, p_act text, p_reason text)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_principal uuid := public.epigraph_principal_id();
    v_public boolean := p_to_group IS NULL;
    r record;
    v_target uuid;
    v_meet_edges uuid[];
    v_rows bigint;
    v_rewritten bigint;
    v_edges bigint := 0;
    v_widened uuid[] := ARRAY[]::uuid[];
    v_kept jsonb := '[]'::jsonb;
    v_merged jsonb := '[]'::jsonb;
    v_tr record;
    v_moved jsonb;
    v_moved_ids uuid[];
    v_closed jsonb;
    v_copied uuid[];
    v_dis jsonb;
    v_audit uuid;
    v_merge uuid;
    v_mark jsonb;
BEGIN
    IF p_act IS NULL OR p_act NOT IN ('publicize', 'share')
       OR (p_act = 'publicize') <> v_public THEN
        RAISE EXCEPTION 'PTW01: epigraph_widen_act_papers: act % with target % is not a widening '
                        'act''s shape', p_act, p_to_group
            USING ERRCODE = '22023';
    END IF;
    IF p_claims IS NULL OR p_from IS NULL THEN
        RETURN;
    END IF;

    FOR r IN
        SELECT p.id, p.doi, p.owner_group_id, p.licence, p.title, p.journal,
               p.abstract_text, p.source_digest
          FROM public.papers p
         WHERE p.visibility::text = 'group'
           AND p.owner_group_id = ANY (p_from)
           AND EXISTS (SELECT 1 FROM public.edges e
                        WHERE e.source_type = 'paper' AND e.source_id = p.id
                          AND e.target_type = 'claim' AND e.target_id = ANY (p_claims))
         ORDER BY p.id
           FOR UPDATE OF p
    LOOP
        -- (a) Nothing the paper references stays narrower than the target.
        IF EXISTS (
            SELECT 1
              FROM public.edges e
              LEFT JOIN public.claims c
                     ON c.id = CASE WHEN e.source_type = 'paper' AND e.source_id = r.id
                                    THEN e.target_id ELSE e.source_id END
                    AND 'claim' = CASE WHEN e.source_type = 'paper' AND e.source_id = r.id
                                       THEN e.target_type ELSE e.source_type END
              LEFT JOIN public.evidence v
                     ON v.id = CASE WHEN e.source_type = 'paper' AND e.source_id = r.id
                                    THEN e.target_id ELSE e.source_id END
                    AND 'evidence' = CASE WHEN e.source_type = 'paper' AND e.source_id = r.id
                                          THEN e.target_type ELSE e.source_type END
              LEFT JOIN public.workflows w
                     ON w.id = CASE WHEN e.source_type = 'paper' AND e.source_id = r.id
                                    THEN e.target_id ELSE e.source_id END
                    AND 'workflow' = CASE WHEN e.source_type = 'paper' AND e.source_id = r.id
                                          THEN e.target_type ELSE e.source_type END
              LEFT JOIN public.papers o
                     ON o.id = CASE WHEN e.source_type = 'paper' AND e.source_id = r.id
                                    THEN e.target_id ELSE e.source_id END
                    AND 'paper' = CASE WHEN e.source_type = 'paper' AND e.source_id = r.id
                                       THEN e.target_type ELSE e.source_type END
                    AND o.id <> r.id
             WHERE ((e.source_type = 'paper' AND e.source_id = r.id)
                    OR (e.target_type = 'paper' AND e.target_id = r.id))
               AND COALESCE(c.visibility, v.visibility, w.visibility, o.visibility) IS NOT NULL
               AND NOT (COALESCE(c.visibility, v.visibility, w.visibility, o.visibility)::text
                            = 'public'
                        OR (NOT v_public
                            AND COALESCE(c.owner_group_id, v.owner_group_id, w.owner_group_id,
                                         o.owner_group_id) = p_to_group))) THEN
            v_kept := v_kept || jsonb_build_array(
                jsonb_build_object('paper_id', r.id, 'why', 'narrower_reference'));
            CONTINUE;
        END IF;

        -- (b) The target scope's row of the same document key.
        v_target := NULL;
        SELECT t.id INTO v_target
          FROM public.papers t
         WHERE t.doi = r.doi AND t.id <> r.id
           AND CASE WHEN v_public THEN t.visibility::text = 'public'
                    ELSE t.visibility::text = 'group' AND t.owner_group_id = p_to_group END
         FOR UPDATE;
        -- (b') A MERGE into the target scope's row, unless it may not run. A
        -- licensed row is never moved onto another key (255; 376's PKC06), so
        -- it is kept: an operator clears or matches the licence first.
        IF v_target IS NOT NULL AND r.licence IS NOT NULL THEN
            v_kept := v_kept || jsonb_build_array(
                jsonb_build_object('paper_id', r.id, 'why', 'licensed',
                                   'target_paper_id', v_target));
            CONTINUE;
        END IF;
        -- An edge between the two rows would become a self-edge (and its
        -- revert could not tell which end moved): kept, as merge-papers
        -- refuses it.
        IF v_target IS NOT NULL AND EXISTS (SELECT 1 FROM public.edges e
                                            WHERE (e.source_type = 'paper' AND e.source_id = r.id
                                                   AND e.target_type = 'paper'
                                                   AND e.target_id = v_target)
                                               OR (e.source_type = 'paper' AND e.source_id = v_target
                                                   AND e.target_type = 'paper'
                                                   AND e.target_id = r.id)) THEN
            v_kept := v_kept || jsonb_build_array(
                jsonb_build_object('paper_id', r.id, 'why', 'edge_to_target',
                                   'target_paper_id', v_target));
            CONTINUE;
        END IF;
        -- (c) The incident edges on their meet now, or declared (publicize's
        -- selection, over the paper's edges): re-met below once the paper,
        -- or the edges, moved.
        SELECT array_agg(m.id) INTO v_meet_edges
          FROM (
            SELECT e.id, e.visibility, e.owner_group_id, e.co_owner_group_id,
                   e.declared_owner_group_id AS dg,
                   COALESCE(s.v, 'public')::text AS sv,
                   COALESCE(s.g, '00000000-0000-0000-0000-000000000000'::uuid) AS sg,
                   COALESCE(t.v, 'public')::text AS tv,
                   COALESCE(t.g, '00000000-0000-0000-0000-000000000000'::uuid) AS tg,
                   CASE WHEN public.epigraph_edge_writer_scope(e.source_type, e.target_type)
                             AND EXISTS (SELECT 1 FROM public.groups wg
                                          WHERE wg.id = e.writer_group_id)
                        THEN e.writer_group_id END AS wg
              FROM public.edges e
              CROSS JOIN LATERAL public.epigraph_node_tenancy(e.source_id, e.source_type) s
              CROSS JOIN LATERAL public.epigraph_node_tenancy(e.target_id, e.target_type) t
             WHERE (e.source_type = 'paper' AND e.source_id = r.id)
                OR (e.target_type = 'paper' AND e.target_id = r.id)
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

        IF v_target IS NULL THEN
            -- (d) In place.
            -- The guard's per-row, per-transaction declaration (section 3).
            PERFORM pg_catalog.set_config('epigraph.paper_widening_act',
                                          pg_catalog.pg_current_xact_id()::text || ':'
                                              || r.id::text, true);
            IF v_public THEN
                UPDATE public.papers p SET visibility = 'public'
                 WHERE p.id = r.id AND p.visibility::text = 'group'
                   AND p.owner_group_id = r.owner_group_id;
            ELSE
                UPDATE public.papers p SET owner_group_id = p_to_group
                 WHERE p.id = r.id AND p.visibility::text = 'group'
                   AND p.owner_group_id = r.owner_group_id;
            END IF;
            GET DIAGNOSTICS v_rows = ROW_COUNT;
            PERFORM pg_catalog.set_config('epigraph.paper_widening_act', '', true);
            IF v_rows <> 1 THEN
                RAISE EXCEPTION 'PTW02: paper % changed while the % ran; nothing was changed, retry',
                                r.id, p_act
                    USING ERRCODE = '40001';
            END IF;
        ELSE
            -- (d') Merge: the moved edges first.
            SELECT x.title, x.journal, x.abstract_text, x.source_digest INTO v_tr
              FROM public.papers x WHERE x.id = v_target;
            -- Metadata disagreements are recorded on the survivor's merge
            -- record, never written onto it and never blocking.
            SELECT COALESCE(jsonb_object_agg(d.f, jsonb_build_object('survivor', d.sv,
                                                                     'merged', d.mv)),
                            '{}'::jsonb)
              INTO v_dis
              FROM (VALUES ('title', v_tr.title, r.title),
                           ('journal', v_tr.journal, r.journal),
                           ('abstract_text', v_tr.abstract_text, r.abstract_text),
                           ('source_digest', v_tr.source_digest, r.source_digest))
                   AS d(f, sv, mv)
             WHERE d.mv IS NOT NULL AND d.mv IS DISTINCT FROM d.sv;

            -- Every edge naming the merged row, as either end, any
            -- relationship, in force or retracted, is re-pointed to the
            -- survivor (the same edge row: 120/284's re-point trigger meets it
            -- with the survivor but never widens it, so (e) re-meets it),
            -- under the ingest declaration so each keeps its ingest marker:
            -- the assertion is still its principal's.
            PERFORM pg_catalog.set_config('epigraph.ingest_written_edge', 'on', true);
            WITH mv AS (
                UPDATE public.edges e
                   SET source_id = CASE WHEN e.source_type = 'paper' AND e.source_id = r.id
                                        THEN v_target ELSE e.source_id END,
                       target_id = CASE WHEN e.target_type = 'paper' AND e.target_id = r.id
                                        THEN v_target ELSE e.target_id END
                 WHERE (e.source_type = 'paper' AND e.source_id = r.id)
                    OR (e.target_type = 'paper' AND e.target_id = r.id)
                RETURNING e.id, e.relationship::text AS rel,
                          CASE WHEN e.source_type = 'paper' AND e.source_id = v_target
                                    AND e.target_type = 'paper' AND e.target_id = v_target
                               THEN 'both'
                               WHEN e.source_type = 'paper' AND e.source_id = v_target
                               THEN 'source' ELSE 'target' END AS end_
            )
            SELECT COALESCE(jsonb_agg(jsonb_build_object('edge_id', mv.id, 'end', mv.end_,
                                                         'relationship', mv.rel)
                                      ORDER BY mv.id), '[]'::jsonb),
                   COALESCE(array_agg(mv.id ORDER BY mv.id), ARRAY[]::uuid[])
              INTO v_moved, v_moved_ids
              FROM mv;
            PERFORM pg_catalog.set_config('epigraph.ingest_written_edge', '', true);
        END IF;

        -- (e) Re-meet (publicize's rule; a re-pointed edge's trigger never
        -- widens it, so the merge needs this too).
        IF v_meet_edges IS NOT NULL THEN
            WITH ep AS (
              SELECT e.id,
                     e.declared_owner_group_id AS dg, e.declared_co_owner_group_id AS dco,
                     COALESCE(s.v, 'public')::text AS sv,
                     COALESCE(s.g, '00000000-0000-0000-0000-000000000000'::uuid) AS sg,
                     COALESCE(t.v, 'public')::text AS tv,
                     COALESCE(t.g, '00000000-0000-0000-0000-000000000000'::uuid) AS tg,
                     CASE WHEN public.epigraph_edge_writer_scope(e.source_type, e.target_type)
                               AND EXISTS (SELECT 1 FROM public.groups wg
                                            WHERE wg.id = e.writer_group_id)
                          THEN e.writer_group_id END AS wg
                FROM public.edges e
                CROSS JOIN LATERAL public.epigraph_node_tenancy(e.source_id, e.source_type) s
                CROSS JOIN LATERAL public.epigraph_node_tenancy(e.target_id, e.target_type) t
               WHERE e.id = ANY (v_meet_edges)
               ORDER BY e.id
            ), meet AS (
              SELECT ep.id, ep.dg, ep.dco,
                     (CASE WHEN ep.sv = 'public' AND ep.tv = 'public'
                           THEN 'public' ELSE 'group' END)::varchar(16) AS v,
                     CASE WHEN ep.sv = 'public' AND ep.tv = 'public'
                               THEN COALESCE(ep.wg, '00000000-0000-0000-0000-000000000000'::uuid)
                          WHEN ep.sv = 'public' THEN ep.tg
                          ELSE ep.sg END AS g,
                     CASE WHEN ep.sv = 'group' AND ep.tv = 'group' AND ep.sg <> ep.tg
                               THEN ep.tg ELSE NULL END AS co
                FROM ep
            ), decided AS (
              SELECT m.id, d.v, d.g, d.co
                FROM meet m
                CROSS JOIN LATERAL public.epigraph_edge_declared_meet(m.dg, m.dco, m.v, m.g, m.co) d
            ), upd AS (
              UPDATE public.edges e
                 SET visibility = m.v, owner_group_id = m.g, co_owner_group_id = m.co
                FROM decided m
               WHERE m.id = e.id
                 AND m.g IS NOT NULL
                 AND (e.visibility, e.owner_group_id, e.co_owner_group_id)
                     IS DISTINCT FROM (m.v, m.g, m.co)
              RETURNING e.id
            )
            SELECT count(*) INTO v_rewritten FROM upd;
            v_edges := v_edges + v_rewritten;
        END IF;
        IF v_target IS NOT NULL THEN
            -- A moved edge that now states, in force, a fact the survivor
            -- already held in force (same ends, relationship, ingest
            -- principal and tenancy: merge-papers' parallel rule) is closed,
            -- so no fact is held twice; its window is recorded for the
            -- revert. Two principals' rows of one fact are not parallel: the
            -- document is still counted once (one paper).
            WITH par AS (
                SELECT m.id, m.valid_to AS prior
                  FROM public.edges m
                 WHERE m.id = ANY (v_moved_ids)
                   AND (m.valid_to IS NULL OR m.valid_to > now())
                   AND EXISTS (
                       SELECT 1 FROM public.edges c
                        WHERE NOT (c.id = ANY (v_moved_ids))
                          AND c.relationship = m.relationship
                          AND (c.valid_to IS NULL OR c.valid_to > now())
                          AND c.source_id = m.source_id AND c.source_type = m.source_type
                          AND c.target_id = m.target_id AND c.target_type = m.target_type
                          AND COALESCE(c.properties -> 'ingest_written' ->> 'by',
                                       (SELECT min(substr(l, 28)) FROM unnest(c.labels) l
                                         WHERE l LIKE 'epigraph:ingest_written_by:%'))
                              IS NOT DISTINCT FROM
                              COALESCE(m.properties -> 'ingest_written' ->> 'by',
                                       (SELECT min(substr(l, 28)) FROM unnest(m.labels) l
                                         WHERE l LIKE 'epigraph:ingest_written_by:%'))
                          AND (c.properties ->> 'ingested_by')
                              IS NOT DISTINCT FROM (m.properties ->> 'ingested_by')
                          AND c.visibility = m.visibility
                          AND c.owner_group_id IS NOT DISTINCT FROM m.owner_group_id
                          AND c.co_owner_group_id IS NOT DISTINCT FROM m.co_owner_group_id)
                 ORDER BY m.id
                   FOR UPDATE
            ), cl AS (
                UPDATE public.edges e SET valid_to = now()
                  FROM par WHERE e.id = par.id
                RETURNING e.id, par.prior, e.valid_to
            )
            SELECT COALESCE(jsonb_object_agg(cl.id::text,
                                             jsonb_build_object('prior_valid_to', cl.prior,
                                                                'valid_to', cl.valid_to)),
                            '{}'::jsonb)
              INTO v_closed
              FROM cl;

            -- Every ingest's provenance: each principal's ingest record is
            -- copied onto the survivor unless the survivor has one of that
            -- principal (its own wins), as merge-papers does.
            WITH ins AS (
                INSERT INTO public.paper_ingest_records
                    (paper_id, ingested_by, human_id, prompt_snapshot_id, snapshot_started_at,
                     workflow_id, tool, ingested_at)
                SELECT v_target, d.ingested_by, d.human_id, d.prompt_snapshot_id,
                       d.snapshot_started_at, d.workflow_id, d.tool, d.ingested_at
                  FROM public.paper_ingest_records d WHERE d.paper_id = r.id
                ON CONFLICT DO NOTHING
                RETURNING ingested_by
            )
            SELECT COALESCE(array_agg(ins.ingested_by ORDER BY ins.ingested_by),
                            ARRAY[]::uuid[])
              INTO v_copied FROM ins;

            -- The merged row is RETIRED, not deleted: re-keyed through 376's
            -- audited definer, so no lookup of the document's key reaches it
            -- and a later private ingest of the document by its group gets a
            -- row of its own. Its merge record is the redirect (section 6).
            -- 376's definer clears the row's unresolved-key mark with the
            -- re-key; the record keeps it for the revert.
            v_mark := NULL;
            SELECT jsonb_build_object('marked_at', u.marked_at, 'audit_id', u.audit_id)
              INTO v_mark
              FROM public.paper_key_unresolved u WHERE u.paper_id = r.id;
            v_audit := public.epigraph_correct_paper_doi(
                r.id, 'urn:epigraph:merged:' || r.id::text,
                'paper widening (' || p_act || '): merged into paper ' || v_target::text
                || ': ' || p_reason);

            INSERT INTO public.paper_merges
                (act, merged_paper_id, merged_into, old_doi, retired_doi, from_group_id,
                 to_group_id, principal_id, reason, moved_edges, closed_edges,
                 records_copied, disagreements, correction_audit_id, unresolved_mark)
            VALUES (p_act, r.id, v_target, r.doi, 'urn:epigraph:merged:' || r.id::text,
                    r.owner_group_id, p_to_group, v_principal, p_reason, v_moved, v_closed,
                    v_copied, v_dis, v_audit, v_mark)
            RETURNING id INTO v_merge;

            v_edges := v_edges + cardinality(v_moved_ids);
            v_merged := v_merged || jsonb_build_array(
                jsonb_build_object('paper_id', r.id, 'merged_into', v_target,
                                   'merge_id', v_merge, 'edges_moved', cardinality(v_moved_ids),
                                   'edges_closed', (SELECT count(*) FROM jsonb_object_keys(v_closed)),
                                   'records_copied', cardinality(v_copied),
                                   'disagreements', (SELECT COALESCE(jsonb_agg(k ORDER BY k), '[]'::jsonb)
                                                       FROM jsonb_object_keys(v_dis) k)));
        ELSE
            v_widened := v_widened || r.id;
        END IF;
    END LOOP;

    IF cardinality(v_widened) > 0 OR jsonb_array_length(v_kept) > 0
       OR jsonb_array_length(v_merged) > 0 THEN
        INSERT INTO public.security_events (event_type, agent_id, success, details)
        VALUES ('paper.widened', v_principal, true,
                jsonb_build_object('act', p_act,
                                   'claim_ids', to_jsonb(p_claims),
                                   'from_group_ids', to_jsonb(p_from),
                                   'to_group_id', p_to_group,
                                   'reason', p_reason,
                                   'papers_widened', to_jsonb(v_widened),
                                   'papers_merged', v_merged,
                                   'papers_kept', v_kept,
                                   'edges_rewritten', v_edges,
                                   'migration', 406,
                                   'session_user', session_user::text));
    END IF;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_widen_act_papers(uuid[], uuid[], uuid, text, text)
    FROM PUBLIC;

-- ===================================================================
-- 5. THE TWO WIDENING ACTS: 370's bodies plus one statement each
-- ===================================================================
-- Each body below is 370's text with exactly one inserted statement (the
-- call of section 4, after the claims and their edges moved and before the
-- scoped folds are cleared); `paper_widening_406.rs` strips it and compares
-- the md5 with 370's. Disarmed of papers (no group paper names the act's
-- claims) the call writes nothing and each act does what 370's did.
CREATE OR REPLACE FUNCTION public.epigraph_publicize_claims(p_claim_ids uuid[], p_reason text)
RETURNS TABLE (claim_id uuid, outcome text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_principal uuid := public.epigraph_principal_id();
    v_readable uuid[] := public.epigraph_session_groups();
    v_ids uuid[];
    v_cls_ids uuid[];
    v_cls_out text[];
    v_cls_own uuid[];
    v_todo uuid[];
    v_evidence uuid[];
    v_meet_edges uuid[];
    v_bad boolean;
    v_edges bigint := 0;
    v_ev_edges bigint := 0;
    v_scoped bigint := 0;
    v_divergence bigint := 0;
    v_pinned bigint := 0;
    v_owners uuid[];
    v_moved bigint := 0;
    v_human uuid;
    v_operated boolean;
    v_decl_held bigint := 0;
BEGIN
    IF v_principal IS NULL THEN
        RAISE EXCEPTION 'VIS01: publicize needs an authenticated principal; nothing was changed'
            USING ERRCODE = '42501';
    END IF;
    IF p_reason IS NULL OR length(btrim(p_reason)) = 0 THEN
        RAISE EXCEPTION 'VIS03: publicize needs a non-empty reason; nothing was changed'
            USING ERRCODE = '22023';
    END IF;
    SELECT array_agg(DISTINCT x) INTO v_ids FROM unnest(p_claim_ids) x WHERE x IS NOT NULL;
    IF v_ids IS NULL OR cardinality(v_ids) > 500 THEN
        RAISE EXCEPTION 'VIS03: publicize takes 1 to 500 claim ids; nothing was changed'
            USING ERRCODE = '22023';
    END IF;

    -- Section 1: an operated agent acts on no authority of its own.
    v_human := public.epigraph_human_of(v_principal, false);
    v_operated := v_human IS NOT NULL AND v_human <> v_principal;

    -- Lock what may be acted on before classifying it (206's header: DECIDED
    -- ON THE ROWS IT WRITES).
    PERFORM 1 FROM public.claims c
      WHERE c.id = ANY(v_ids) AND c.visibility::text = 'group'
        AND c.owner_group_id = ANY(COALESCE(v_readable, ARRAY[]::uuid[]))
      ORDER BY c.id FOR NO KEY UPDATE;

    SELECT array_agg(i.id ORDER BY i.id),
           array_agg(CASE
             WHEN c.id IS NULL
                  OR NOT (c.visibility::text = 'public'
                          OR c.owner_group_id = ANY(COALESCE(v_readable, ARRAY[]::uuid[])))
               THEN 'not_found'
             WHEN v_operated THEN 'refused_not_human'
             WHEN c.visibility::text = 'public' THEN 'already_public'
             WHEN NOT EXISTS (SELECT 1 FROM public.epigraph_live_memberships(v_principal) m
                               WHERE m.group_id = c.owner_group_id AND m.role = 'admin')
               THEN 'refused_not_admin'
             WHEN EXISTS (SELECT 1 FROM public.claim_encryption ce WHERE ce.claim_id = c.id)
               THEN 'refused_sealed'
             ELSE 'publicize'
           END ORDER BY i.id),
           array_agg(c.owner_group_id ORDER BY i.id)
      INTO v_cls_ids, v_cls_out, v_cls_own
      FROM unnest(v_ids) AS i(id)
      LEFT JOIN public.claims c ON c.id = i.id;

    SELECT COALESCE(bool_or(u.o NOT IN ('publicize', 'already_public')), false),
           array_agg(u.id ORDER BY u.id) FILTER (WHERE u.o = 'publicize'),
           array_agg(DISTINCT u.g) FILTER (WHERE u.o = 'publicize')
      INTO v_bad, v_todo, v_owners
      FROM unnest(v_cls_ids, v_cls_out, v_cls_own) AS u(id, o, g);
    IF v_bad OR v_todo IS NULL THEN
        RETURN QUERY SELECT u.id, u.o FROM unnest(v_cls_ids, v_cls_out) AS u(id, o) ORDER BY u.id;
        RETURN;
    END IF;

    -- 370: once armed, an agent widens only a group it holds a live declared
    -- share_publicize scope in (a no-op disarmed).
    PERFORM public.epigraph_require_agent_scope(v_principal, o.g, 'share_publicize')
       FROM unnest(v_owners) AS o(g) ORDER BY o.g;

    -- The moved claims' evidence, read before the claims UPDATE moves it
    -- (section 1).
    SELECT COALESCE(array_agg(ev.id ORDER BY ev.id), ARRAY[]::uuid[]) INTO v_evidence
      FROM public.evidence ev WHERE ev.claim_id = ANY(v_todo);

    -- The edges whose tuple is their endpoint meet NOW, before anything moves:
    -- those incident to a moved claim (206) and those incident to its
    -- evidence (section 1). 284: and every DECLARED edge incident to them
    -- (260's record), on or off its meet; it is recomputed below by the
    -- privatization re-meet's rule, never widened to the meet.
    SELECT array_agg(m.id) INTO v_meet_edges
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
         WHERE e.source_id = ANY(v_todo) OR e.target_id = ANY(v_todo)
            OR (e.source_type = 'evidence' AND e.source_id = ANY(v_evidence))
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

    SELECT count(*) INTO v_pinned
      FROM public.evidence ev
      JOIN public.evidence_visibility_pins vp ON vp.evidence_id = ev.id
     WHERE ev.claim_id = ANY(v_todo);

    PERFORM pg_catalog.set_config('search_path', 'public, pg_temp', true);  -- see 206's header
    -- THE widening statement, and the only one the GUC is armed around.
    PERFORM set_config('epigraph.allow_declassify', 'yes', true);
    UPDATE public.claims c
       SET visibility = 'public', updated_at = now()
      FROM unnest(v_cls_ids, v_cls_out, v_cls_own) AS u(id, o, g)
     WHERE c.id = u.id AND u.o = 'publicize'
       AND c.visibility::text = 'group' AND c.owner_group_id = u.g;
    GET DIAGNOSTICS v_moved = ROW_COUNT;
    PERFORM set_config('epigraph.allow_declassify', '', true);
    IF v_moved <> cardinality(v_todo) THEN
        RAISE EXCEPTION 'VIS04: % of % claim(s) changed owner or visibility while publicize ran; '
                        'nothing was changed, retry', cardinality(v_todo) - v_moved,
                        cardinality(v_todo) USING ERRCODE = '40001';
    END IF;

    IF v_meet_edges IS NOT NULL THEN
        WITH ep AS (
          SELECT e.id,
                 e.declared_owner_group_id AS dg, e.declared_co_owner_group_id AS dco,
                 COALESCE(s.v, 'public')::text AS sv,
                 COALESCE(s.g, '00000000-0000-0000-0000-000000000000'::uuid) AS sg,
                 COALESCE(t.v, 'public')::text AS tv,
                 COALESCE(t.g, '00000000-0000-0000-0000-000000000000'::uuid) AS tg,
                 CASE WHEN public.epigraph_edge_writer_scope(e.source_type, e.target_type)
                           AND EXISTS (SELECT 1 FROM public.groups wg
                                        WHERE wg.id = e.writer_group_id)
                      THEN e.writer_group_id END AS wg
            FROM public.edges e
            CROSS JOIN LATERAL public.epigraph_node_tenancy(e.source_id, e.source_type) s
            CROSS JOIN LATERAL public.epigraph_node_tenancy(e.target_id, e.target_type) t
           WHERE e.id = ANY(v_meet_edges)
           ORDER BY e.id
        ), meet AS (
          SELECT ep.id, ep.dg, ep.dco,
                 (CASE WHEN ep.sv = 'public' AND ep.tv = 'public'
                       THEN 'public' ELSE 'group' END)::varchar(16) AS v,
                 CASE WHEN ep.sv = 'public' AND ep.tv = 'public'
                           THEN COALESCE(ep.wg, '00000000-0000-0000-0000-000000000000'::uuid)
                      WHEN ep.sv = 'public' THEN ep.tg
                      ELSE ep.sg END AS g,
                 CASE WHEN ep.sv = 'group' AND ep.tv = 'group' AND ep.sg <> ep.tg
                           THEN ep.tg ELSE NULL END AS co
            FROM ep
        ), decided AS (
          -- 284: a derived edge takes the meet; a DECLARED one the meet
          -- intersected with its declaration (`epigraph_edge_declared_meet`,
          -- the privatization re-meet's rule): its exact declaration when
          -- the meet is public, so publicize never widens it.
          SELECT m.id, m.dg, m.v AS mv, m.g AS mg, m.co AS mco,
                 d.v, d.g, d.co, d.unmet
            FROM meet m
            CROSS JOIN LATERAL public.epigraph_edge_declared_meet(m.dg, m.dco, m.v, m.g, m.co) d
        ), held AS (
          -- The declared edges kept off their meet (or `unmet`), for the
          -- audit row.
          SELECT count(*) AS n FROM decided h
           WHERE h.dg IS NOT NULL
             AND (h.unmet OR (h.v, h.g, h.co) IS DISTINCT FROM (h.mv, h.mg, h.mco))
        ), upd AS (
          UPDATE public.edges e
             SET visibility = m.v, owner_group_id = m.g, co_owner_group_id = m.co
            FROM decided m
           WHERE m.id = e.id
             AND m.g IS NOT NULL
             AND (e.visibility, e.owner_group_id, e.co_owner_group_id)
                 IS DISTINCT FROM (m.v, m.g, m.co)
          RETURNING e.source_id, e.source_type, e.target_id, e.target_type
        )
        -- `evidence_edges_rewritten` counts the edges reached ONLY through a
        -- moved claim's evidence (section 1), as share's count does: an edge
        -- between a moved claim and its own evidence is a 206 edge.
        SELECT count(*),
               count(*) FILTER (WHERE (upd.source_type = 'evidence'
                                       OR upd.target_type = 'evidence')
                                  AND NOT (upd.source_id = ANY(v_todo)
                                           OR upd.target_id = ANY(v_todo))),
               (SELECT h.n FROM held h)
          INTO v_edges, v_ev_edges, v_decl_held
          FROM upd;
    END IF;

    -- 406: the act's group papers follow their claims (section 4).
    PERFORM public.epigraph_widen_act_papers(v_todo, v_owners, NULL, 'publicize', p_reason);

    -- 215 section 3: the moved claims' stored scoped folds are stale.
    DELETE FROM public.ds_combined_beliefs d WHERE d.claim_id = ANY(v_todo);
    GET DIAGNOSTICS v_scoped = ROW_COUNT;
    DELETE FROM public.ds_bayesian_divergence dv WHERE dv.claim_id = ANY(v_todo);
    GET DIAGNOSTICS v_divergence = ROW_COUNT;

    INSERT INTO public.security_events (event_type, agent_id, success, details)
    VALUES ('claim.publicized', v_principal, true,
            jsonb_build_object('claim_ids', to_jsonb(v_todo),
                               'owner_group_ids', to_jsonb(v_owners),
                               'reason', p_reason,
                               'edges_widened', v_edges,
                               'declared_edges_held', v_decl_held,
                               'evidence_edges_rewritten', v_ev_edges,
                               'scoped_beliefs_cleared', v_scoped,
                               'divergence_rows_cleared', v_divergence,
                               'evidence_kept_private', v_pinned,
                               'migration', 354,
                               'session_user', session_user::text));
    PERFORM pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true);

    RETURN QUERY
        SELECT u.id, CASE WHEN u.o = 'publicize' THEN 'publicized' ELSE u.o END
          FROM unnest(v_cls_ids, v_cls_out) AS u(id, o) ORDER BY u.id;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_publicize_claims(uuid[], text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION public.epigraph_share_claims_with_team(
    p_claim_ids uuid[], p_group_id uuid, p_reason text)
RETURNS TABLE (claim_id uuid, outcome text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_principal uuid := public.epigraph_principal_id();
    v_readable uuid[] := public.epigraph_session_groups();
    v_home uuid;
    v_home_admin boolean;
    v_team_ok boolean;
    v_ids uuid[];
    v_cls_ids uuid[];
    v_cls_out text[];
    v_bad boolean;
    v_moved bigint := 0;
    v_evidence uuid[];
    v_meet_edges uuid[];
    v_ev_edges bigint := 0;
    v_scoped bigint := 0;
    v_divergence bigint := 0;
    v_human uuid;
    v_operated boolean;
    v_decl_held bigint := 0;
BEGIN
    IF v_principal IS NULL THEN
        RAISE EXCEPTION 'VIS01: sharing with a team needs an authenticated principal; '
                        'nothing was changed' USING ERRCODE = '42501';
    END IF;
    IF p_reason IS NULL OR length(btrim(p_reason)) = 0 OR p_group_id IS NULL THEN
        RAISE EXCEPTION 'VIS03: share_claims_with_team needs a group and a non-empty reason; '
                        'nothing was changed' USING ERRCODE = '22023';
    END IF;
    SELECT array_agg(DISTINCT x) INTO v_ids FROM unnest(p_claim_ids) x WHERE x IS NOT NULL;
    IF v_ids IS NULL OR cardinality(v_ids) > 500 THEN
        RAISE EXCEPTION 'VIS03: share_claims_with_team takes 1 to 500 claim ids; nothing was '
                        'changed' USING ERRCODE = '22023';
    END IF;

    -- Section 1: an operated agent acts on no authority of its own.
    v_human := public.epigraph_human_of(v_principal, false);
    v_operated := v_human IS NOT NULL AND v_human <> v_principal;

    SELECT a.operator_group_id INTO v_home FROM public.epigraph_operator_actor(v_principal) a;
    IF v_home IS NULL THEN
        SELECT g.id INTO v_home FROM public.groups g
         WHERE g.did_key = 'did:epigraph:personal:' || v_principal::text
           AND g.kind = 'personal';
    END IF;
    v_home_admin := v_home IS NOT NULL AND EXISTS (
        SELECT 1 FROM public.epigraph_live_memberships(v_principal) m
         WHERE m.group_id = v_home AND m.role = 'admin');
    v_team_ok := p_group_id IS DISTINCT FROM v_home AND EXISTS (
        SELECT 1 FROM public.epigraph_writable_teams(v_principal) t
         WHERE t.group_id = p_group_id AND t.via = 'own');

    -- Lock, then classify (206 section 4, and its header).
    PERFORM 1 FROM public.claims c
      WHERE c.id = ANY(v_ids) AND c.visibility::text = 'group'
        AND c.owner_group_id = ANY(COALESCE(v_readable, ARRAY[]::uuid[]))
      ORDER BY c.id FOR NO KEY UPDATE;

    SELECT array_agg(i.id ORDER BY i.id),
           array_agg(CASE
             WHEN c.id IS NULL
                  OR NOT (c.visibility::text = 'public'
                          OR c.owner_group_id = ANY(COALESCE(v_readable, ARRAY[]::uuid[])))
               THEN 'not_found'
             WHEN v_operated THEN 'refused_not_human'
             WHEN c.visibility::text <> 'group' OR c.owner_group_id IS DISTINCT FROM v_home
               THEN 'refused_not_private'
             WHEN c.agent_id IS DISTINCT FROM v_principal AND NOT v_home_admin
               THEN 'refused_not_author'
             WHEN EXISTS (SELECT 1 FROM public.claim_encryption ce WHERE ce.claim_id = c.id)
               THEN 'refused_sealed'
             WHEN NOT v_team_ok THEN 'refused_not_team_writer'
             ELSE 'share'
           END ORDER BY i.id)
      INTO v_cls_ids, v_cls_out
      FROM unnest(v_ids) AS i(id)
      LEFT JOIN public.claims c ON c.id = i.id;

    SELECT COALESCE(bool_or(u.o <> 'share'), false) INTO v_bad FROM unnest(v_cls_out) AS u(o);
    IF v_bad THEN
        RETURN QUERY SELECT u.id, u.o FROM unnest(v_cls_ids, v_cls_out) AS u(id, o) ORDER BY u.id;
        RETURN;
    END IF;

    -- 370: once armed, an agent shares only out of a group it holds a live
    -- declared share_publicize scope in (a no-op disarmed).
    PERFORM public.epigraph_require_agent_scope(v_principal, v_home, 'share_publicize');

    -- The moved claims' evidence, and the edges on it whose tuple is their
    -- endpoint meet, read before the claims UPDATE moves the evidence
    -- (section 1). Never both-public here, so no writer scope. 284: and every
    -- DECLARED edge on it (260's record), on or off its meet; it is
    -- recomputed below by the privatization re-meet's rule, so it is never
    -- re-owned to the team. (The moved claims' own edges are re-met by the
    -- propagation, which applies the same rule since 284.)
    SELECT COALESCE(array_agg(ev.id ORDER BY ev.id), ARRAY[]::uuid[]) INTO v_evidence
      FROM public.evidence ev WHERE ev.claim_id = ANY(v_cls_ids);
    SELECT array_agg(m.id) INTO v_meet_edges
      FROM (
        SELECT e.id, e.visibility, e.owner_group_id, e.co_owner_group_id,
               e.declared_owner_group_id AS dg,
               COALESCE(s.v, 'public')::text AS sv,
               COALESCE(s.g, '00000000-0000-0000-0000-000000000000'::uuid) AS sg,
               COALESCE(t.v, 'public')::text AS tv,
               COALESCE(t.g, '00000000-0000-0000-0000-000000000000'::uuid) AS tg
          FROM public.edges e
          CROSS JOIN LATERAL public.epigraph_node_tenancy(e.source_id, e.source_type) s
          CROSS JOIN LATERAL public.epigraph_node_tenancy(e.target_id, e.target_type) t
         WHERE (e.source_type = 'evidence' AND e.source_id = ANY(v_evidence))
            OR (e.target_type = 'evidence' AND e.target_id = ANY(v_evidence))
      ) m
     WHERE m.dg IS NOT NULL
        OR (NOT (m.sv = 'public' AND m.tv = 'public')
            AND (m.visibility::text, m.owner_group_id, m.co_owner_group_id) IS NOT DISTINCT FROM (
             'group',
             CASE WHEN m.sv = 'public' THEN m.tg ELSE m.sg END,
             CASE WHEN m.sv = 'group' AND m.tv = 'group' AND m.sg <> m.tg
                       THEN m.tg ELSE NULL END));

    PERFORM pg_catalog.set_config('search_path', 'public, pg_temp', true);  -- see 206's header
    UPDATE public.claims c
       SET owner_group_id = p_group_id, updated_at = now()
     WHERE c.id = ANY(v_cls_ids) AND c.owner_group_id = v_home AND c.visibility::text = 'group';
    GET DIAGNOSTICS v_moved = ROW_COUNT;
    IF v_moved <> cardinality(v_cls_ids) THEN
        RAISE EXCEPTION 'VIS04: % of % claim(s) changed owner or visibility while '
                        'share_claims_with_team ran; nothing was changed, retry',
                        cardinality(v_cls_ids) - v_moved, cardinality(v_cls_ids)
            USING ERRCODE = '40001';
    END IF;

    IF v_meet_edges IS NOT NULL THEN
        WITH ep AS (
          SELECT e.id,
                 e.declared_owner_group_id AS dg, e.declared_co_owner_group_id AS dco,
                 COALESCE(s.v, 'public')::text AS sv,
                 COALESCE(s.g, '00000000-0000-0000-0000-000000000000'::uuid) AS sg,
                 COALESCE(t.v, 'public')::text AS tv,
                 COALESCE(t.g, '00000000-0000-0000-0000-000000000000'::uuid) AS tg
            FROM public.edges e
            CROSS JOIN LATERAL public.epigraph_node_tenancy(e.source_id, e.source_type) s
            CROSS JOIN LATERAL public.epigraph_node_tenancy(e.target_id, e.target_type) t
           WHERE e.id = ANY(v_meet_edges)
           ORDER BY e.id
        ), meet AS (
          SELECT ep.id, ep.dg, ep.dco,
                 'group'::varchar(16) AS v,
                 CASE WHEN ep.sv = 'public' THEN ep.tg ELSE ep.sg END AS g,
                 CASE WHEN ep.sv = 'group' AND ep.tv = 'group' AND ep.sg <> ep.tg
                           THEN ep.tg ELSE NULL END AS co
            FROM ep
           WHERE NOT (ep.sv = 'public' AND ep.tv = 'public')
        ), decided AS (
          -- 284: a derived edge takes the meet; a DECLARED one the meet
          -- intersected with its declaration (`epigraph_edge_declared_meet`,
          -- the privatization re-meet's rule), never the team alone.
          SELECT m.id, m.dg, m.v AS mv, m.g AS mg, m.co AS mco,
                 d.v, d.g, d.co, d.unmet
            FROM meet m
            CROSS JOIN LATERAL public.epigraph_edge_declared_meet(m.dg, m.dco, m.v, m.g, m.co) d
        ), upd AS (
          UPDATE public.edges e
             SET visibility = m.v, owner_group_id = m.g, co_owner_group_id = m.co
            FROM decided m
           WHERE m.id = e.id
             AND m.g IS NOT NULL
             AND (e.visibility, e.owner_group_id, e.co_owner_group_id)
                 IS DISTINCT FROM (m.v, m.g, m.co)
          RETURNING e.id
        )
        -- The declared edges kept off their meet (or `unmet`), for the audit
        -- row.
        SELECT (SELECT count(*) FROM upd),
               (SELECT count(*) FROM decided h
                 WHERE h.dg IS NOT NULL
                   AND (h.unmet OR (h.v, h.g, h.co) IS DISTINCT FROM (h.mv, h.mg, h.mco)))
          INTO v_ev_edges, v_decl_held;
    END IF;

    -- 406: the act's group papers follow their claims (section 4).
    PERFORM public.epigraph_widen_act_papers(v_cls_ids, ARRAY[v_home], p_group_id, 'share',
                                             p_reason);

    -- 215 section 3: the moved claims' stored scoped folds are stale.
    DELETE FROM public.ds_combined_beliefs d WHERE d.claim_id = ANY(v_cls_ids);
    GET DIAGNOSTICS v_scoped = ROW_COUNT;
    DELETE FROM public.ds_bayesian_divergence dv WHERE dv.claim_id = ANY(v_cls_ids);
    GET DIAGNOSTICS v_divergence = ROW_COUNT;

    INSERT INTO public.security_events (event_type, agent_id, success, details)
    VALUES ('claim.shared_with_team', v_principal, true,
            jsonb_build_object('claim_ids', to_jsonb(v_cls_ids), 'from_group_id', v_home,
                               'to_group_id', p_group_id, 'reason', p_reason,
                               'evidence_edges_rewritten', v_ev_edges,
                               'declared_evidence_edges_held', v_decl_held,
                               'scoped_beliefs_cleared', v_scoped,
                               'divergence_rows_cleared', v_divergence,
                               'migration', 354, 'session_user', session_user::text));
    PERFORM pg_catalog.set_config('search_path', 'pg_catalog, pg_temp', true);

    RETURN QUERY SELECT u.id, 'shared'::text FROM unnest(v_cls_ids) AS u(id) ORDER BY u.id;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_share_claims_with_team(uuid[], uuid, text) FROM PUBLIC;

-- ===================================================================
-- 6. THE REDIRECT AND THE REVERT
-- ===================================================================

-- The row a merged paper id now resolves to: the survivor at the end of its
-- chain of live (not reverted) merges, or NULL when the paper was not merged.
-- Answered only to a session that may read BOTH the merged row and the
-- survivor (246's `papers_read` arms, spelled here as 366 spells them: inside
-- the frame the table's policy passes everything), so nobody outside the
-- merged row's group learns that it existed or where it went.
CREATE OR REPLACE FUNCTION public.epigraph_paper_merged_into(p_paper uuid)
RETURNS uuid
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_bypass boolean := public.epigraph_bypass();
    v_groups uuid[] := COALESCE(public.epigraph_session_groups(), ARRAY[]::uuid[]);
    v_cur uuid := p_paper;
    v_next uuid;
    v_hops integer := 0;
BEGIN
    IF p_paper IS NULL THEN
        RETURN NULL;
    END IF;
    LOOP
        SELECT m.merged_into INTO v_next
          FROM public.paper_merges m
         WHERE m.merged_paper_id = v_cur AND m.reverted_at IS NULL;
        EXIT WHEN v_next IS NULL OR v_hops >= 16;
        v_cur := v_next;
        v_hops := v_hops + 1;
    END LOOP;
    IF v_cur = p_paper THEN
        RETURN NULL;
    END IF;
    IF v_bypass THEN
        RETURN v_cur;
    END IF;
    IF (SELECT count(*) FROM public.papers p
         WHERE p.id IN (p_paper, v_cur)
           AND (p.visibility::text = 'public' OR p.owner_group_id = ANY (v_groups))) <> 2 THEN
        RETURN NULL;
    END IF;
    RETURN v_cur;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_paper_merged_into(uuid) FROM PUBLIC;

-- Revert one merge (maintenance only: no application EXECUTE). In one
-- transaction: the merged row's key is restored, only while it still holds
-- the retired key and no other row of its scope holds the old key again
-- (with a hand-written `doi.correct` audit row, as merge-papers' reversal
-- writes), with the unresolved-key mark the retirement cleared; every
-- recorded edge is re-pointed back, only while it still runs
-- from or to the survivor at the recorded end with the recorded relationship
-- (an edge moved since is left and counted); every edge the merge closed is
-- re-opened, only while it still holds the window the merge set; the record
-- is stamped reverted (so the redirect stops answering) and one
-- `paper.merge_reverted` security event is written. The ingest-record copies
-- stay on the survivor: the maintenance role holds no DELETE on
-- `paper_ingest_records`, each copy names a principal whose ingest of the
-- document is real, and the listing reads a record only beside that
-- principal's edges on the row. The claims the act widened stay widened (an
-- in-window `narrow_claims` narrows them). Refuses, changing nothing:
--   PTM01 no such merge; PTM02 a blank reason; PTM03 already reverted;
--   PTM04 the old key is held again in the merged row's scope;
--   PTM05 the merged row no longer holds its retired key.
CREATE OR REPLACE FUNCTION public.epigraph_revert_paper_merge(p_merge uuid, p_reason text)
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    m record;
    x record;
    v_rows bigint;
    v_back bigint := 0;
    v_left bigint := 0;
    v_reopened bigint := 0;
    v_report jsonb;
BEGIN
    IF p_reason IS NULL OR btrim(p_reason) = '' THEN
        RAISE EXCEPTION 'PTM02: reverting a paper merge needs a reason; nothing was changed'
            USING ERRCODE = '22023';
    END IF;
    SELECT * INTO m FROM public.paper_merges pm WHERE pm.id = p_merge FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'PTM01: no paper merge %; nothing was changed', p_merge
            USING ERRCODE = '22023';
    END IF;
    IF m.reverted_at IS NOT NULL THEN
        RAISE EXCEPTION 'PTM03: paper merge % was reverted at %; nothing was changed',
                        p_merge, m.reverted_at
            USING ERRCODE = '55000';
    END IF;
    PERFORM 1 FROM public.papers p
      WHERE p.id IN (m.merged_paper_id, m.merged_into) ORDER BY p.id FOR UPDATE;
    IF EXISTS (SELECT 1 FROM public.papers k, public.papers s
                WHERE s.id = m.merged_paper_id AND k.id <> s.id AND k.doi = m.old_doi
                  AND (CASE WHEN k.visibility::text = 'public'
                            THEN '00000000-0000-0000-0000-000000000000'::uuid
                            ELSE k.owner_group_id END)
                      = (CASE WHEN s.visibility::text = 'public'
                              THEN '00000000-0000-0000-0000-000000000000'::uuid
                              ELSE s.owner_group_id END)) THEN
        RAISE EXCEPTION 'PTM04: another row of paper %''s scope holds its old key again; '
                        'nothing was changed', m.merged_paper_id
            USING ERRCODE = '55000';
    END IF;
    UPDATE public.papers p SET doi = m.old_doi
     WHERE p.id = m.merged_paper_id AND p.doi = m.retired_doi;
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    IF v_rows <> 1 THEN
        RAISE EXCEPTION 'PTM05: paper % no longer holds its retired key; nothing was changed',
                        m.merged_paper_id
            USING ERRCODE = '55000';
    END IF;
    INSERT INTO public.paper_correction_audit
        (paper_id, act, old_doi, new_doi, reason, principal_id, actor)
    VALUES (m.merged_paper_id, 'doi.correct', m.retired_doi, m.old_doi,
            'paper merge ' || p_merge::text || ' reverted: ' || p_reason,
            public.epigraph_principal_id(), session_user::text);
    -- The unresolved-key mark the retirement cleared comes back with the key.
    IF m.unresolved_mark IS NOT NULL THEN
        INSERT INTO public.paper_key_unresolved (paper_id, marked_at, audit_id)
        VALUES (m.merged_paper_id, (m.unresolved_mark ->> 'marked_at')::timestamptz,
                (m.unresolved_mark ->> 'audit_id')::uuid)
        ON CONFLICT (paper_id) DO NOTHING;
    END IF;

    PERFORM pg_catalog.set_config('epigraph.ingest_written_edge', 'on', true);
    FOR x IN SELECT (j ->> 'edge_id')::uuid AS id, j ->> 'end' AS end_,
                    j ->> 'relationship' AS rel
               FROM jsonb_array_elements(m.moved_edges) j
              ORDER BY 1
    LOOP
        UPDATE public.edges e
           SET source_id = CASE WHEN x.end_ IN ('source', 'both')
                                THEN m.merged_paper_id ELSE e.source_id END,
               target_id = CASE WHEN x.end_ IN ('target', 'both')
                                THEN m.merged_paper_id ELSE e.target_id END
         WHERE e.id = x.id AND e.relationship::text = x.rel
           AND (x.end_ NOT IN ('source', 'both')
                OR (e.source_type = 'paper' AND e.source_id = m.merged_into))
           AND (x.end_ NOT IN ('target', 'both')
                OR (e.target_type = 'paper' AND e.target_id = m.merged_into));
        GET DIAGNOSTICS v_rows = ROW_COUNT;
        v_back := v_back + v_rows;
        v_left := v_left + 1 - v_rows;
    END LOOP;
    PERFORM pg_catalog.set_config('epigraph.ingest_written_edge', '', true);

    FOR x IN SELECT k::uuid AS id, (v ->> 'prior_valid_to')::timestamptz AS prior,
                    (v ->> 'valid_to')::timestamptz AS set_to
               FROM jsonb_each(m.closed_edges) AS c(k, v)
              ORDER BY 1
    LOOP
        UPDATE public.edges e SET valid_to = x.prior
         WHERE e.id = x.id AND e.valid_to = x.set_to;
        GET DIAGNOSTICS v_rows = ROW_COUNT;
        v_reopened := v_reopened + v_rows;
    END LOOP;

    v_report := jsonb_build_object('merge_id', p_merge,
                                   'paper_id', m.merged_paper_id,
                                   'merged_into', m.merged_into,
                                   'edges_moved_back', v_back,
                                   'edges_left', v_left,
                                   'edges_reopened', v_reopened,
                                   'unresolved_mark_restored', m.unresolved_mark IS NOT NULL,
                                   'records_kept_on_survivor', to_jsonb(m.records_copied));
    UPDATE public.paper_merges pm
       SET reverted_at = now(), reverted_by = session_user::text,
           revert_reason = p_reason, revert_report = v_report
     WHERE pm.id = p_merge;
    INSERT INTO public.security_events (event_type, agent_id, success, details)
    VALUES ('paper.merge_reverted', public.epigraph_principal_id(), true,
            v_report || jsonb_build_object('reason', p_reason, 'migration', 406,
                                           'session_user', session_user::text));
    RETURN v_report;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_revert_paper_merge(uuid, text) FROM PUBLIC;

-- ===================================================================
-- 9. OWNERSHIP AND GRANTS
-- ===================================================================
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_paper_foreign_references(uuid, uuid) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_paper_edges_follow() '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_widen_act_papers(uuid[], uuid[], uuid, text, '
                'text) OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_paper_merged_into(uuid) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_revert_paper_merge(uuid, text) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_publicize_claims(uuid[], text) '
                'OWNER TO epigraph_maintenance';
        EXECUTE 'ALTER FUNCTION public.epigraph_share_claims_with_team(uuid[], uuid, text) '
                'OWNER TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 406 definers '
                     'are owned by the migrating role.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'REVOKE EXECUTE ON FUNCTION public.epigraph_paper_foreign_references(uuid, '
                'uuid) FROM epigraph_app';
        EXECUTE 'REVOKE EXECUTE ON FUNCTION public.epigraph_paper_edges_follow() '
                'FROM epigraph_app';
        EXECUTE 'REVOKE EXECUTE ON FUNCTION public.epigraph_widen_act_papers(uuid[], uuid[], '
                'uuid, text, text) FROM epigraph_app';
        EXECUTE 'REVOKE EXECUTE ON FUNCTION public.epigraph_revert_paper_merge(uuid, text) '
                'FROM epigraph_app';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_paper_merged_into(uuid) '
                'TO epigraph_app';
    END IF;
END $$;
