-- 365: the database refuses any write that makes a level-2 paragraph claim of
-- a paper whose licence does not permit retention public (backlog 8f7182ed).
--
-- ===================================================================
-- 0. WHY
-- ===================================================================
--
-- A document ingest writes one level-2 claim per paragraph, and its `content`
-- IS the paragraph, verbatim (`epigraph_ingest::document::builder::
-- build_ingest_plan`; Tier-1 extraction is verbatim by design). 349 keeps the
-- passage out of the EVIDENCE row unless the paper's licence permits it, but
-- the paragraph claim itself carried the same text, and nothing stopped it
-- being public: an ingest with `visibility: public`, or a later
-- `publicize_claims` of a team's paragraph claims, republished the
-- publisher's prose to every reader, the unauthenticated public-only reader
-- included.
--
-- The rule decided for this item: a paragraph claim stays VERBATIM (the
-- Tier-1 model is unchanged, no locator-and-hash rewrite of `content`) and
-- stays team-scoped. What the database refuses is the PUBLIC flip of such a
-- claim, by whichever statement makes it.
--
-- ===================================================================
-- 1. WHAT THIS FILE DOES
-- ===================================================================
--
-- A claim is "a paragraph claim of a paper that does not permit retention"
-- when it is level 2 (`properties->>'level' = '2'`) and a
-- `paper -ingested_claim-> claim` record with `created_claim = true` (the
-- ingest that CREATED the claim, `ClaimIngestRepository`) comes from a paper
-- for which this session reads no row whose licence
-- `epigraph_passage_retention_permitted` (349) admits. NULL is not a licence
-- that permits (349's rule), so an unlicensed paper's paragraphs stay
-- non-public. The creating record counts IN FORCE OR NOT: `delete_edge`, the
-- REST edge delete and `patch_edge` with `valid_to` all RETRACT (set
-- `valid_to`, the row survives), and a writer who could retract the record
-- would otherwise unblock the publicize with two ordinary tool calls. Where
-- the claim came from does not change when its record is taken out of force.
--
--   1. `public.epigraph_paragraph_claim_licence_guard()`, a SECURITY INVOKER
--      trigger function on `claims`, attached as two BEFORE ROW triggers:
--        * `claims_paragraph_licence_insert`: an INSERT of a public level-2
--          claim (the walk inserts the claim before its record, so this arm
--          only bites a record written first);
--        * `claims_paragraph_licence_update`: an UPDATE that makes a claim
--          public (`visibility` changes to `public`) while its new or old
--          level is 2. The publicize definer's UPDATE is the usual one. A
--          write to an ALREADY public claim (a label, a property, a belief)
--          does not fire it, so paragraph claims made public before 365 stay
--          writable (and public: see section 2).
--   2. `public.epigraph_ingest_record_licence_guard()`, a SECURITY INVOKER
--      trigger function on `edges`, attached as `edges_ingest_record_licence`,
--      BEFORE INSERT of an in-force `ingested_claim` record with
--      `created_claim = true` from a paper onto a claim that is ALREADY
--      public and level 2. The walk persists the claim, sets its properties
--      (the level) and only then writes its record, so a public-visibility
--      ingest of such a paper is refused here, inside the walk's
--      transaction: nothing of that ingest is written.
--   Both refuse with `LIC05: ...`, SQLSTATE 42501, the claim id in DETAIL.
--   `epigraph_db::refusal_codes` registers LIC05 for every caller
--   (`Answer::Guard(Authority)`): HTTP answers 403 with the message, MCP the
--   message as an `INVALID_REQUEST` (visibility tools) or the coded tool error.
--   3. Refuses to apply (`LIC08`, nothing applied) unless all three triggers
--      are present and enabled afterwards and `epigraph_app` may EXECUTE
--      `epigraph_passage_retention_permitted` (349's grant).
--
-- WHAT THE GUARD READS. INVOKER on purpose, as 349: the functions read
-- nothing the session could not read itself, so the refusal tells the caller
-- only that a record it reads (or the claim it is writing) came from such a
-- paper. That makes the guard fail closed on ONE side only:
--   * a creating record whose PAPER ROW this session cannot read refuses the
--     flip, as a paper with no permitting licence does (fails closed);
--   * a creating RECORD this session cannot read is not seen at all, and the
--     flip is allowed (fails open).
-- Today the second case does not arise: every UPDATE that makes an existing
-- claim public runs as a session that reads every row (the public INSERT of
-- an ingest is judged by the edges trigger, on rows the walk itself wrote). The application's one path,
-- the `epigraph_publicize_claims` definer, is owned by `epigraph_maintenance`
-- (242, section D), so its UPDATE fires the trigger as that owner with
-- `epigraph_definer_bypass()` true; the restore tools (section 3's operator
-- note: the CLI restrict and reown reverts, the privatization revert job) run
-- on the maintenance DSN.
-- An application-role statement that set `claims.visibility = 'public'`
-- directly would be judged only on the records its session reads; a new
-- writer of that kind must run inside such a definer, or this guard must
-- change.
--
-- Not a paragraph claim of a paper, so never refused here: a level-0/1/3
-- claim (thesis, section summary, atom), a claim with no creating record (a
-- claim filed directly, a workflow step at level 2), and a claim a paper's
-- ingest only converged on (`created_claim = false`: its content is someone
-- else's statement).
--
-- ===================================================================
-- 2. WHAT IT CANNOT CLOSE
-- ===================================================================
--
--   * Paragraph claims already public. 365 changes no row; a claim published
--     before it stays public. Finding them needs a read of the deployed
--     database (section 3); withdrawing them is a separate, operator-decided
--     data item.
--   * Text the database cannot tie to a paper. Anyone who can read a
--     paragraph claim can file its text as a new claim of their own and
--     publish that. The guard is provenance- and shape-based, like 349's:
--     it stops the ingest and publicize flows (and bugs in them)
--     republishing a paragraph, not a writer set on copying the text.
--   * A rewritten level. `patch_claim` merges `properties`, so a writer of
--     the paragraph claim can change its `level` before a team admin
--     publicizes it: two ordinary calls. Open residual; closing it means
--     refusing a `level` change on a claim with a creating record (a further
--     item, not this migration).
--   * An UPDATE of an existing record edge's `created_claim`. The application
--     layer refuses that key on every edge write (`RESERVED_EDGE_PROPERTIES`;
--     the regression test pins it for `patch_edge`); the edges trigger judges
--     INSERTs only. Retracting the record does NOT unblock the claim (section
--     1: a retracted creating record still counts).
--   * A DELETE of the record row. No application tool deletes one
--     (`delete_edge`, the REST delete and `patch_edge` retract); the
--     operator's own backfill undo (`epigraph-cli backfill_markers`) deletes
--     the records it wrote, and a direct SQL session of the edge's owner
--     group could (115/120's `edges_delete_owner`).
--   * The maintenance DSN and superuser, which can disable a trigger (as in
--     349).
--
-- ===================================================================
-- 3. DEPLOY AND UNDO
-- ===================================================================
--
-- No binary depends on 365 and every binary runs on it. OPERATOR NOTE: after
-- 365, an ingest with `visibility: public` of a document whose paper has no
-- permitting licence (most papers: an unset licence does not permit) is
-- refused whole (LIC05), where it used to succeed. A synchronous walk (the
-- operator `ingest-document` CLI, the `ingest_document_spine` tool) returns
-- the refusal; the detached `ingest_document` / `ingest_document_inline`
-- tools still answer `queued`, and their background walk then fails and
-- writes nothing (logged). There is no HTTP document-ingest route. Ingest
-- such a paper to a team, or set its licence first through
-- `epigraph_set_paper_licence` (255) on the maintenance DSN.
--
-- OPERATOR NOTE, licence per paper ROW: the guard reads the licence on the
-- paper row whose ingest created the claim, not on the document. Since 246 a
-- document can have one paper row per scope, so a group's private copy of a
-- paper whose PUBLIC row is CC-BY has its own (usually unset) licence, and
-- its paragraph claims are refused at publicize until the operator records
-- the licence on that row too.
--
-- OPERATOR NOTE, restore and revert tools: the trigger fires on the
-- maintenance DSN as on every other session. An operator tool that puts a
-- claim BACK to public (the `epigraph-cli operator` restrict revert and the
-- reown revert, which write the recorded visibility back, and the
-- privatization undo in `epigraph_db::repos::privatization`) is refused LIC05
-- for its WHOLE batch when the batch holds a closed-licence paragraph claim
-- that was public before 365. That is the rule applied, not a fault: such a
-- claim stays non-public once taken out of public. Revert the batch without
-- that claim, or record a permitting licence on its paper row first.
--
-- Measure before
-- applying (prod, read-only, as a superuser so every row is read): the public
-- ingests a scheduled job or workflow still makes, and the paragraph claims
-- already public that this rule would refuse today:
--   SELECT count(DISTINCT c.id) FROM claims c
--     JOIN edges e ON e.target_id = c.id AND e.target_type = 'claim'
--                 AND e.source_type = 'paper' AND e.relationship = 'ingested_claim'
--                 AND (e.properties ->> 'created_claim') = 'true'
--    WHERE c.visibility::text = 'public' AND (c.properties ->> 'level') = '2'
--      AND NOT EXISTS (SELECT 1 FROM papers p WHERE p.id = e.source_id
--                         AND epigraph_passage_retention_permitted(p.licence));
-- Undo: docs/runbooks/365-undo.sql.

SET LOCAL lock_timeout = '3s';

-- ===================================================================
-- 4. THE CLAIMS GUARD
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_paragraph_claim_licence_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.edges e
                WHERE e.target_id = NEW.id
                  AND e.target_type = 'claim'
                  AND e.source_type = 'paper'
                  AND e.relationship = 'ingested_claim'
                  AND (e.properties ->> 'created_claim') = 'true'
                  AND NOT EXISTS (
                      SELECT 1 FROM public.papers p
                       WHERE p.id = e.source_id
                         AND public.epigraph_passage_retention_permitted(p.licence))) THEN
        RAISE EXCEPTION 'LIC05: this claim is a paragraph of a paper whose licence does not '
                        'permit republishing its text, so it stays team-scoped and cannot be '
                        'made public; nothing was changed (migration 365)'
            USING ERRCODE = '42501', DETAIL = NEW.id::text,
                  TABLE = 'claims', SCHEMA = 'public';
    END IF;
    RETURN NEW;
END $$;

COMMENT ON FUNCTION public.epigraph_paragraph_claim_licence_guard() IS
    'Refuses making a level-2 claim public when a created_claim ingest record (in force or '
    'retracted) '
    'comes from a paper with no readable row whose licence epigraph_passage_retention_permitted '
    'admits (migration 365, backlog 8f7182ed). SECURITY INVOKER, fails closed.';

DROP TRIGGER IF EXISTS claims_paragraph_licence_insert ON public.claims;
CREATE TRIGGER claims_paragraph_licence_insert
    BEFORE INSERT ON public.claims
    FOR EACH ROW
    WHEN (NEW.visibility::text = 'public' AND (NEW.properties ->> 'level') = '2')
    EXECUTE FUNCTION public.epigraph_paragraph_claim_licence_guard();

DROP TRIGGER IF EXISTS claims_paragraph_licence_update ON public.claims;
CREATE TRIGGER claims_paragraph_licence_update
    BEFORE UPDATE OF visibility ON public.claims
    FOR EACH ROW
    WHEN (NEW.visibility::text = 'public'
          AND OLD.visibility::text IS DISTINCT FROM 'public'
          AND ((NEW.properties ->> 'level') = '2' OR (OLD.properties ->> 'level') = '2'))
    EXECUTE FUNCTION public.epigraph_paragraph_claim_licence_guard();

-- ===================================================================
-- 5. THE INGEST-RECORD GUARD
-- ===================================================================
CREATE OR REPLACE FUNCTION public.epigraph_ingest_record_licence_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NEW.source_type IS DISTINCT FROM 'paper'
       OR NEW.target_type IS DISTINCT FROM 'claim'
       OR (NEW.valid_to IS NOT NULL AND NEW.valid_to <= pg_catalog.now()) THEN
        RETURN NEW;
    END IF;
    IF EXISTS (SELECT 1 FROM public.claims c
                WHERE c.id = NEW.target_id
                  AND c.visibility::text = 'public'
                  AND (c.properties ->> 'level') = '2')
       AND NOT EXISTS (SELECT 1 FROM public.papers p
                        WHERE p.id = NEW.source_id
                          AND public.epigraph_passage_retention_permitted(p.licence)) THEN
        RAISE EXCEPTION 'LIC05: this claim is a paragraph of a paper whose licence does not '
                        'permit republishing its text, so it stays team-scoped and cannot be '
                        'made public; ingest the paper to a team, or have an operator record '
                        'a licence that permits it; nothing was changed (migration 365)'
            USING ERRCODE = '42501', DETAIL = NEW.target_id::text,
                  TABLE = 'edges', SCHEMA = 'public';
    END IF;
    RETURN NEW;
END $$;

COMMENT ON FUNCTION public.epigraph_ingest_record_licence_guard() IS
    'Refuses an in-force created_claim ingest record from a paper with no readable row whose '
    'licence epigraph_passage_retention_permitted admits onto a public level-2 claim: the '
    'public-visibility ingest of such a paper''s paragraphs (migration 365, backlog 8f7182ed).';

DROP TRIGGER IF EXISTS edges_ingest_record_licence ON public.edges;
CREATE TRIGGER edges_ingest_record_licence
    BEFORE INSERT ON public.edges
    FOR EACH ROW
    WHEN (NEW.relationship = 'ingested_claim' AND (NEW.properties ->> 'created_claim') = 'true')
    EXECUTE FUNCTION public.epigraph_ingest_record_licence_guard();

-- ===================================================================
-- 6. THE END STATE
-- ===================================================================
DO $$
DECLARE
    v_n integer;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app')
       AND NOT has_function_privilege('epigraph_app',
               'public.epigraph_passage_retention_permitted(text)', 'EXECUTE') THEN
        RAISE EXCEPTION 'LIC08: epigraph_app cannot EXECUTE '
                        'epigraph_passage_retention_permitted, so every guarded write would '
                        'fail 42501; nothing was applied' USING ERRCODE = '55000';
    END IF;
    SELECT count(*) INTO v_n
      FROM pg_catalog.pg_trigger t
     WHERE t.tgenabled = 'O'
       AND ((t.tgrelid = 'public.claims'::regclass
             AND t.tgname IN ('claims_paragraph_licence_insert', 'claims_paragraph_licence_update')
             AND t.tgfoid = 'public.epigraph_paragraph_claim_licence_guard()'::regprocedure)
         OR (t.tgrelid = 'public.edges'::regclass
             AND t.tgname = 'edges_ingest_record_licence'
             AND t.tgfoid = 'public.epigraph_ingest_record_licence_guard()'::regprocedure));
    IF v_n <> 3 THEN
        RAISE EXCEPTION 'LIC08: 365 expected its three paragraph-licence triggers enabled on '
                        'public.claims and public.edges, found %; nothing was applied', v_n
            USING ERRCODE = '55000';
    END IF;
END $$;
