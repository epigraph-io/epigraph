-- 554: a writer can name the group that owns a new evidence row (backlog
-- burndown E-12).
--
-- ===================================================================
-- 1. THE RULE
-- ===================================================================
--
-- The owner of an evidence row was the claim's group, or the writer's own group
-- on a public claim of another party (114, 469). A writer that records evidence
-- FOR a team, on a public claim the team does not own, had no way to say so.
--
-- An INSERT into `evidence` that gives `owner_group_id` and leaves `visibility`
-- out now NAMES the owner. In `epigraph_attach_writer_owner()`:
--
--   * the session must have a principal and be able to add evidence for that
--     group: the group is in its stamped write set, or is a team 392 lets an
--     operated agent add evidence for (scope class `evidence_write`, once
--     scopes are armed);
--   * on a public claim of another group the row is the named group's: public,
--     `writer_owned`, so it stays there when the claim's owner changes and goes
--     to the claim when the claim narrows, as every such row does (114);
--   * on a claim of the named group itself the row inherits, as without a name;
--   * evidence on a team's claim is the team's: a session that can add evidence
--     for the claim's team cannot name another group there, its own included;
--   * any other name is refused (42501) and nothing is written: a group the
--     session cannot write for, a claim it cannot read, a private claim of
--     another group. Every refusal of a name has one text, so it does not tell
--     a hidden group or claim from one that does not exist. The group is judged
--     before the claim is read. Other guards on the table answer as before.
--
-- It is decided on the claim row 479 and 484 lock, taken as before.
--
-- ===================================================================
-- 2. NOT CHANGED HERE
-- ===================================================================
--
-- * A row that names nothing, and one that gives the whole pair (`visibility`
--   AND `owner_group_id`): 484's rules, statement for statement.
-- * `mass_functions`, `reasoning_traces` and `challenges`: no name is read.
-- * Sessions 114 calls privileged (maintenance): the row inherits from the
--   claim. `EvidenceRepository::create_for_owner` reads the owner back and
--   refuses when it is not the one it named.
-- * The edge between the evidence and its claim, and every stored row.
--
-- ===================================================================
-- 3. DEPLOY AND UNDO
-- ===================================================================
--
-- ORDER: after 484. Before any client that calls
-- `EvidenceRepository::create_for_owner` serves: without 554 that call refuses
-- and writes nothing. No binary of this repository calls it. The precondition
-- refuses (55000) over any body but 484's. No table is locked.
-- Undo: `docs/runbooks/554-undo.sql`, BEFORE `484-undo.sql`.
-- **Applied to throwaway databases only.**
SET LOCAL lock_timeout = '3s';

DO $$
DECLARE
    v_attach text;
BEGIN
    SELECT md5(p.prosrc) INTO v_attach FROM pg_catalog.pg_proc p
     WHERE p.oid = to_regprocedure('public.epigraph_attach_writer_owner()');
    IF v_attach IS DISTINCT FROM '3a220e1e019cc18d4bdfff1202dd20e9' THEN
        RAISE EXCEPTION '554: epigraph_attach_writer_owner (prosrc md5 %) is not the body this '
                        'file was written from (484''s); re-derive 554 from the live body. '
                        'Nothing was changed', COALESCE(v_attach, '(absent)')
              USING ERRCODE = '55000';
    END IF;
END $$;

-- 484's body; delta = arms (i) and (j), and the refusal in (c). CREATE OR
-- REPLACE keeps the owner and the ACL.
CREATE OR REPLACE FUNCTION public.epigraph_attach_writer_owner() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER
SET search_path = public, pg_temp AS $$
DECLARE g uuid; v character varying(16); w uuid; cls text[]; ops boolean;
        named uuid;
BEGIN
    -- (a) Never caller-declared.
    NEW.writer_owned := false;
    IF NEW.claim_id IS NULL THEN RETURN NEW; END IF;
    -- (b) Privileged: unchanged.
    IF public.epigraph_session_is_privileged_writer() THEN RETURN NEW; END IF;
    -- 392's teams can be asked for (its undo drops the function).
    ops := COALESCE(pg_catalog.has_function_privilege(
               to_regprocedure('public.epigraph_session_operator_teams(text[])'), 'EXECUTE'),
               false);
    -- (i) 554: an evidence row that gives an owner and no visibility NAMES its
    -- owner. Asked before the claim is read: a group the session's principal
    -- writes, or a team 392 lets it add evidence for.
    IF TG_TABLE_NAME = 'evidence' AND NEW.visibility IS NULL
       AND NEW.owner_group_id IS NOT NULL THEN
        named := NEW.owner_group_id;
        NEW.owner_group_id := NULL;
        IF public.epigraph_principal_id() IS NOT NULL
           AND named = ANY (public.epigraph_writable_groups()) THEN
            NULL;
        ELSIF ops AND named = ANY (
                  public.epigraph_session_operator_teams(ARRAY['evidence_write'])) THEN
            NULL;
        ELSE
            RAISE EXCEPTION 'epigraph tenancy: evidence names an owner group, and this '
                        'session cannot store evidence for that group on that claim. '
                        'Nothing was written' USING ERRCODE = '42501';
        END IF;
    END IF;
    -- (c) The session's own RLS-filtered read.
    SELECT c.owner_group_id, c.visibility INTO g, v
      FROM public.claims c WHERE c.id = NEW.claim_id;
    IF NOT FOUND THEN
        -- 554: a claim that is hidden and one that does not exist answer alike.
        IF named IS NOT NULL THEN
            RAISE EXCEPTION 'epigraph tenancy: evidence names an owner group, and this '
                        'session cannot store evidence for that group on that claim. '
                        'Nothing was written' USING ERRCODE = '42501';
        END IF;
        RETURN NEW;
    END IF;
    IF g = ANY (public.epigraph_writable_groups()) THEN
        -- (d) The claim is the session's to write: inherit, decided on the
        -- LOCKED claim row (479). Still public but another group's once we
        -- have waited: on to (g) and (e), as for any such claim.
        SELECT l.o_owner, l.o_vis INTO g, v
          FROM public.epigraph_lock_writable_claim_for_attach(NEW.claim_id) l;
    ELSIF v = 'public' THEN
        -- (f) Public, readable, not writable: decided on the LOCKED claim row (W6).
        SELECT l.o_owner, l.o_vis INTO g, v
          FROM public.epigraph_lock_public_claim_for_attach(NEW.claim_id) l;
    ELSE
        -- Private and another group's: (h).
        v := NULL;
    END IF;
    -- (h) 484: not public or the session's to write, or no longer so once we
    -- had waited. Perhaps a team's the session's operator writes, whose rows
    -- 392's policies admit: decided on the LOCKED claim row too.
    IF v IS NULL AND ops THEN
        SELECT l.o_owner, l.o_vis INTO g, v
          FROM public.epigraph_lock_operator_claim_for_attach(NEW.claim_id) l;
    END IF;
    -- (j) 554: the named owner, decided on the LOCKED claim row. The claim's own
    -- group: inherit. Another group: only on a public claim, where the row is
    -- that group's and does not follow the claim's owner, and not on the claim
    -- of a team the session adds evidence for: that evidence is the team's.
    IF named IS NOT NULL THEN
        IF named = g THEN RETURN NEW; END IF;
        IF v IS DISTINCT FROM 'public'
           OR (g = ANY (public.epigraph_writable_groups())
               AND NOT EXISTS (SELECT 1 FROM public.groups gr
                                WHERE gr.id = g AND gr.kind = 'personal'))
           OR (ops AND g = ANY (
                   public.epigraph_session_operator_teams(ARRAY['evidence_write']))) THEN
            RAISE EXCEPTION 'epigraph tenancy: evidence names an owner group, and this '
                        'session cannot store evidence for that group on that claim. '
                        'Nothing was written' USING ERRCODE = '42501';
        END IF;
        NEW.owner_group_id := named;
        NEW.visibility     := 'public';
        NEW.writer_owned   := true;
        RETURN NEW;
    END IF;
    -- No row, a private claim, or the session's own: left to 074, which
    -- inherits from the claim, and the policies decide.
    IF v IS DISTINCT FROM 'public' OR g = ANY (public.epigraph_writable_groups()) THEN
        RETURN NEW;
    END IF;
    -- (g) 469: the locked row's owner is a team the session's live human
    -- operator writes, and the row is one 392's policies admit there: inherit,
    -- as (d) does. The three BBA shapes are 392's `mass_functions` INSERT
    -- policy's, column for column.
    IF TG_TABLE_NAME = 'evidence' THEN
        cls := ARRAY['evidence_write'];
    ELSIF TG_TABLE_NAME = 'mass_functions' THEN
        IF NEW.source_agent_id = public.epigraph_principal_id()
           OR (NEW.combination_method = 'truth_value_seed' AND NEW.evidence_id IS NULL
               AND NEW.slot_kind IS NULL AND NEW.perspective_id IS NULL
               AND NEW.source_agent_id = (SELECT c.agent_id FROM public.claims c
                                           WHERE c.id = NEW.claim_id))
           OR (NEW.combination_method = 'edge_factor' AND NEW.evidence_id IS NULL
               AND NEW.slot_kind = 'edge'
               AND NEW.source_agent_id = (SELECT c.agent_id
                                            FROM public.edges e
                                            JOIN public.claims c ON c.id = e.source_id
                                           WHERE e.id = NEW.slot_id
                                             AND e.target_id = NEW.claim_id)) THEN
            cls := CASE WHEN NEW.slot_kind = 'edge' THEN ARRAY['edge_write']
                        ELSE ARRAY['evidence_write'] END;
        END IF;
    END IF;
    IF cls IS NOT NULL AND ops THEN
        IF g = ANY (public.epigraph_session_operator_teams(cls)) THEN RETURN NEW; END IF;
    END IF;
    -- (e) Another party's public claim: the writer's row.
    w := public.epigraph_writer_group();
    IF w IS NULL THEN RETURN NEW; END IF;
    NEW.owner_group_id := w;
    NEW.visibility     := 'public';
    NEW.writer_owned   := true;
    RETURN NEW;
END $$;
