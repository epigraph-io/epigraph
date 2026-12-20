-- ===================================================================
-- 432-undo.sql: take migration 432 (a supersession's act edge is from the
-- predecessor's recorded retirer; backlog 29e5a7dc) back out, in ONE
-- transaction, on the migration (superuser) DSN.
--
-- READ FIRST. Once undone, arm (e) of the `AUTHORED` source guard no longer
-- compares the act edge's source, and arms (b) and (c) again admit an act
-- edge from the principal or an agent it operates: a principal that
-- supersedes a claim it writes can again, by raw SQL in that transaction,
-- write a second act edge from any agent (migration 432's header, section 1). A 432 binary writes the
-- same act edges either way, so no binary rollback is needed.
--
-- WHAT IT DOES
--   Restores migration 391's body of
--   `public.epigraph_edges_authored_source_guard()` byte for byte (prosrc md5
--   761d5fdc1b78f6018c709ff587b60940), its EXECUTE revocation and its comment.
--   Both of 391's triggers are untouched.
--
-- ORDER: newest first. Run this BEFORE `391-undo.sql`, which drops the
-- function and both triggers, and AFTER the undo of any later migration that
-- re-bodies this function: the precondition below refuses (55000, nothing
-- changed) unless the body is 432's (md5 411aa3196f72ea6ba991de0db94ea8c2)
-- or already 391's (a re-run).
--
-- WHAT IT LEAVES: 432's `_sqlx_migrations` row, and every edge written while
-- 432 was in force. Re-introducing the rule is a NEW migration, never a
-- re-run of 432. Idempotent.
-- ===================================================================
BEGIN;
SET LOCAL lock_timeout = '3s';

-- Precondition: the body is 432's, or already 391's (a re-run). Any other
-- body means a LATER migration re-stated it, and restoring 391's would
-- silently drop that migration's delta: undo it first.
DO $$
DECLARE
    v_found text;
BEGIN
    SELECT md5(p.prosrc) INTO v_found FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_edges_authored_source_guard()');
    IF v_found IS NULL OR v_found NOT IN ('411aa3196f72ea6ba991de0db94ea8c2',   -- 432's
                                          '761d5fdc1b78f6018c709ff587b60940') THEN -- 391's
        RAISE EXCEPTION '432-undo: public.epigraph_edges_authored_source_guard() has md5 %, '
                        'neither 432''s body nor 391''s. A later migration re-stated it; undo '
                        'that one first (nothing was changed)', COALESCE(v_found, '(absent)')
            USING ERRCODE = '55000';
    END IF;
END $$;

-- Migration 391's body, verbatim.
CREATE OR REPLACE FUNCTION public.epigraph_edges_authored_source_guard()
RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_principal uuid;
    v_author uuid;
    v_supersedes uuid;
    v_current boolean;
    v_created timestamptz;
BEGIN
    -- (a) a privileged session, or a maintenance-owned definer frame.
    IF public.epigraph_bypass() OR public.epigraph_definer_bypass() THEN
        RETURN NEW;
    END IF;
    v_principal := public.epigraph_principal_id();
    IF NEW.source_type = 'agent' THEN
        -- (b) the writer itself.
        IF NEW.source_id = v_principal THEN
            RETURN NEW;
        END IF;
        -- (c) an agent the writer operates through a live binding.
        IF v_principal IS NOT NULL
           AND public.epigraph_human_of(NEW.source_id, true) = v_principal THEN
            RETURN NEW;
        END IF;
        IF NEW.target_type = 'claim' THEN
            -- Read as the caller: a claim it cannot see is not found.
            SELECT c.agent_id, c.supersedes, COALESCE(c.is_current, true), c.created_at
              INTO v_author, v_supersedes, v_current, v_created
              FROM public.claims c
             WHERE c.id = NEW.target_id;
            IF FOUND THEN
                -- (d) the claim's own recorded author, on a claim that is no
                -- successor, by an edge that is no act edge.
                IF v_author = NEW.source_id AND v_supersedes IS NULL
                   AND NOT COALESCE(NEW.properties ? 'supersede_act', false) THEN
                    RETURN NEW;
                END IF;
                -- (e) a `supersede_claim` act edge, onto the current
                -- successor this transaction inserted, naming a retired
                -- predecessor this transaction updated.
                IF COALESCE(NEW.properties ->> 'supersede_act' = 'supersede_claim', false)
                   AND v_principal IS NOT NULL
                   AND v_supersedes IS NOT NULL AND v_current
                   AND v_created = pg_catalog.now()
                   AND EXISTS (SELECT 1 FROM public.claims p
                                WHERE p.id = v_supersedes
                                  AND NOT COALESCE(p.is_current, true)
                                  AND p.updated_at = pg_catalog.now()) THEN
                    RETURN NEW;
                END IF;
            END IF;
        END IF;
    END IF;
    RAISE EXCEPTION 'AUT02: an AUTHORED edge records who wrote or restated a claim, so an '
                    'application session writes it only from the agent it writes as (%), an '
                    'agent that agent operates through a live binding, the claim''s own '
                    'recorded author, or a supersession''s actor in the act that wrote the '
                    'successor; this one is from % % and nothing was written',
                    COALESCE(v_principal::text, 'no principal'), NEW.source_type, NEW.source_id
        USING ERRCODE = '42501',
              HINT = 'AUTHORED is written by the act that creates or restates the claim '
                     '(submit_claim, POST /api/v1/claims, a workflow write, supersede_claim), '
                     'never by a generic edge writer.';
END $$;
REVOKE ALL ON FUNCTION public.epigraph_edges_authored_source_guard() FROM PUBLIC;
COMMENT ON FUNCTION public.epigraph_edges_authored_source_guard() IS
    'Migration 391 (backlog 5fb527c4): an application session inserts or re-points an AUTHORED edge only '
    'from its principal, an agent it operates, the target claim''s own author, or as a '
    'supersession''s act edge; AUT02 (42501) otherwise. See the migration header.';

COMMIT;
