-- ===================================================================
-- 461: a resolution is a claim, and resolving again challenges it
-- (backlog 915dc064). Design: docs/architecture/resolutions-are-claims.md
-- ===================================================================
--
-- Before: settling a challenge a second time overwrote the first answer
-- (`epigraph_resolve_challenge`), and settling a conflict a second time filed
-- another accepted challenge. Neither answer had its own provenance.
--
-- Now: every accept or reject writes a RESOLUTION CLAIM (by the application,
-- on the caller's stamped transaction) and one row here that says what it
-- settled. A later resolution of the same subject also files an ordinary
-- pending challenge on every resolution it competes with.
--
-- WHAT THIS FILE ADDS
--   1. `claim_resolutions`, the record. No DML for the application role.
--   2. `epigraph_resolution_home`: who owns and sees a resolution.
--   3. `epigraph_resolution_subject`: THE rule for which resolution stands
--      and which are undecided. A working reading ("the earlier one stands,
--      disputed, until the challenge on it is settled"); change it by
--      replacing this function.
--   4. `epigraph_resolution_begin` / `_record`: the checks and the write.
--   5. Triggers on `claims`: a resolution follows the claims it names, is
--      never wider than they are, and is not retired. One on `challenges`: a
--      withdrawal keeps the record and the rows in step.
--   6. One on `claim_encryption` (`epigraph_resolution_scrub`): a sealed
--      claim's resolutions lose their words with it.
--
-- WHAT IT CHANGES
--   * `epigraph_resolve_challenge` (168, path 190) also refuses (RSV04) a
--     challenge that a resolution claim answers. Otherwise as it was: a binary
--     older than 461 keeps settling through it.
--
-- WHAT IT LEAVES ALONE
--   * Existing settled challenges: no row and no claim is written for them.
--   * Belief: nothing here reads or writes a truth value, a mass function, a
--     factor or an edge.
--
-- DEPLOY: apply before a binary built with this change serves. That binary
-- calls `epigraph_resolution_begin` and reads `claim_resolutions`, so on a
-- database below 461 it refuses to resolve and writes nothing.
-- UNDO: docs/runbooks/461-undo.sql.
--
-- LOCKS: CREATE TRIGGER takes SHARE ROW EXCLUSIVE on `claims`, `challenges`
-- and `claim_encryption`, briefly.

SET LOCAL lock_timeout = '3s';

-- ===================================================================
-- 1. THE RECORD
-- ===================================================================
-- Challenge ids carry no foreign key: sealing a claim deletes its insiders'
-- challenges, and the record of what was decided must outlive them.
CREATE TABLE public.claim_resolutions (
    resolution_claim_id   uuid PRIMARY KEY REFERENCES public.claims(id) ON DELETE CASCADE,
    subject_kind          text NOT NULL
        CONSTRAINT claim_resolutions_kind CHECK (subject_kind IN ('challenge', 'conflict')),
    -- 'challenge:<id>' or 'conflict:<lesser id>:<greater id>'.
    subject_key           text NOT NULL,
    -- The claims named: the challenged claim, or the two of a conflict.
    claim_lo              uuid NOT NULL REFERENCES public.claims(id) ON DELETE CASCADE,
    claim_hi              uuid REFERENCES public.claims(id) ON DELETE CASCADE,
    -- The claim decided about; for a conflict decided by its winner, the loser.
    settled_claim_id      uuid NOT NULL REFERENCES public.claims(id) ON DELETE CASCADE,
    -- The claim it was decided for. On a 'challenge' subject: the other claim
    -- of a conflict whose standing answer the resolver could not read.
    winner_id             uuid REFERENCES public.claims(id) ON DELETE CASCADE,
    -- The verdict on a challenge of `settled_claim_id`.
    verdict               text NOT NULL
        CONSTRAINT claim_resolutions_verdict CHECK (verdict IN ('accepted', 'rejected')),
    -- The challenge row on `settled_claim_id` whose state shows the answer.
    decided_challenge_id  uuid NOT NULL,
    -- Challenges settled for the same conflict before 461, taken over here.
    taken_over_ids        uuid[] NOT NULL DEFAULT '{}',
    seq                   integer NOT NULL CONSTRAINT claim_resolutions_seq CHECK (seq >= 1),
    -- The resolutions this one competes with, and the challenge it filed on
    -- each, in step.
    challenged_ids        uuid[] NOT NULL DEFAULT '{}',
    filed_ids             uuid[] NOT NULL DEFAULT '{}',
    -- True when no resolution stood in its way, so this one was in force at
    -- once.
    opens                 boolean NOT NULL,
    -- 1 for a resolution about ordinary claims, 1 more than the resolution it
    -- is about otherwise.
    level                 integer NOT NULL CONSTRAINT claim_resolutions_level CHECK (level >= 1),
    -- Kept in the settled claim's own group, in words that name no other
    -- claim, because the other claim's readers and writers are others.
    own_home              boolean NOT NULL DEFAULT false,
    -- True while a public resolution is private only because a claim it names
    -- is; it is public again when they all are.
    narrowed              boolean NOT NULL DEFAULT false,
    details               jsonb,
    -- What each challenge row said when it was settled before any resolution
    -- claim existed for it.
    prior_decision        jsonb,
    created_at            timestamptz NOT NULL DEFAULT clock_timestamp(),
    -- The resolution claim's tenancy, kept equal to it by section 6.
    owner_group_id        uuid NOT NULL REFERENCES public.groups(id) ON DELETE RESTRICT,
    visibility            character varying(16) NOT NULL
        CONSTRAINT claim_resolutions_visibility_check CHECK (visibility IN ('public', 'group')),
    CONSTRAINT claim_resolutions_group_needs_real_group CHECK (
        visibility <> 'group' OR owner_group_id NOT IN (
            '00000000-0000-0000-0000-000000000000'::uuid,
            '00000000-0000-0000-0000-00000000dead'::uuid)),
    CONSTRAINT claim_resolutions_filed_in_step CHECK (
        cardinality(challenged_ids) = cardinality(filed_ids)),
    CONSTRAINT claim_resolutions_shape CHECK (
        winner_id IS DISTINCT FROM settled_claim_id AND
        CASE subject_kind
            WHEN 'challenge' THEN claim_hi IS NULL AND settled_claim_id = claim_lo
                                  AND (winner_id IS NULL OR own_home)
            ELSE claim_hi IS NOT NULL AND claim_lo < claim_hi
                 AND settled_claim_id IN (claim_lo, claim_hi)
                 AND (winner_id IS NOT NULL) = (verdict = 'accepted')
        END),
    -- One first resolution of a subject, whatever raced.
    CONSTRAINT claim_resolutions_one_per_seq UNIQUE (subject_key, seq)
);
CREATE INDEX claim_resolutions_filed ON public.claim_resolutions USING gin (filed_ids);
CREATE INDEX claim_resolutions_challenged ON public.claim_resolutions USING gin (challenged_ids);
CREATE INDEX claim_resolutions_taken_over ON public.claim_resolutions USING gin (taken_over_ids);
CREATE INDEX claim_resolutions_decided ON public.claim_resolutions (decided_challenge_id);
CREATE INDEX claim_resolutions_lo ON public.claim_resolutions (claim_lo);
CREATE INDEX claim_resolutions_hi ON public.claim_resolutions (claim_hi)
    WHERE claim_hi IS NOT NULL;
CREATE INDEX claim_resolutions_settled ON public.claim_resolutions (settled_claim_id);
CREATE INDEX claim_resolutions_winner ON public.claim_resolutions (winner_id)
    WHERE winner_id IS NOT NULL;
CREATE INDEX claim_resolutions_group_owner_idx
    ON public.claim_resolutions (owner_group_id) WHERE visibility = 'group';

COMMENT ON TABLE public.claim_resolutions IS
    'Migration 461: one row per resolution claim, saying what it settled. Written only by '
    'epigraph_resolution_record; afterwards only its tenancy follows its claims and only a '
    'seal removes its words. Readable only with the resolution claim and every '
    'claim it names. See docs/architecture/resolutions-are-claims.md.';

ALTER TABLE public.claim_resolutions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.claim_resolutions FORCE ROW LEVEL SECURITY;

CREATE POLICY claim_resolutions_tenancy ON public.claim_resolutions FOR ALL TO PUBLIC
    USING ((SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR visibility = 'public'
        OR owner_group_id = ANY ((SELECT public.epigraph_session_groups())::uuid[]))
    WITH CHECK ((SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR owner_group_id = ANY ((SELECT public.epigraph_writable_groups())::uuid[]));

-- The row names claims, so reading it takes reading each of them, with the
-- reader's own rights.
CREATE POLICY claim_resolutions_claims_readable ON public.claim_resolutions
    AS RESTRICTIVE FOR SELECT TO PUBLIC
    USING ((SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR (EXISTS (SELECT 1 FROM public.claims c WHERE c.id = resolution_claim_id)
            AND EXISTS (SELECT 1 FROM public.claims c WHERE c.id = claim_lo)
            AND (claim_hi IS NULL
                 OR EXISTS (SELECT 1 FROM public.claims c WHERE c.id = claim_hi))
            AND (winner_id IS NULL
                 OR EXISTS (SELECT 1 FROM public.claims c WHERE c.id = winner_id))));

REVOKE ALL ON public.claim_resolutions FROM PUBLIC;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'GRANT SELECT, INSERT ON public.claim_resolutions TO epigraph_maintenance';
        EXECUTE 'GRANT UPDATE (owner_group_id, visibility, narrowed, details, prior_decision) '
                'ON public.claim_resolutions TO epigraph_maintenance';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'REVOKE ALL ON public.claim_resolutions FROM epigraph_app';
        EXECUTE 'GRANT SELECT ON public.claim_resolutions TO epigraph_app';
        EXECUTE 'CREATE POLICY claim_resolutions_elevated_no_insert ON public.claim_resolutions '
                'AS RESTRICTIVE FOR INSERT TO epigraph_app '
                'WITH CHECK (NOT (SELECT public.epigraph_is_elevated()))';
        EXECUTE 'CREATE POLICY claim_resolutions_elevated_no_update ON public.claim_resolutions '
                'AS RESTRICTIVE FOR UPDATE TO epigraph_app '
                'USING (NOT (SELECT public.epigraph_is_elevated()))';
        EXECUTE 'CREATE POLICY claim_resolutions_elevated_no_delete ON public.claim_resolutions '
                'AS RESTRICTIVE FOR DELETE TO epigraph_app '
                'USING (NOT (SELECT public.epigraph_is_elevated()))';
    END IF;
END $$;
CREATE POLICY claim_resolutions_delete_owner ON public.claim_resolutions
    AS RESTRICTIVE FOR DELETE TO PUBLIC
    USING ((SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass())
        OR owner_group_id = ANY ((SELECT public.epigraph_writable_groups())::uuid[]));
CREATE TRIGGER claim_resolutions_owner_immutable
    BEFORE UPDATE OF owner_group_id ON public.claim_resolutions
    FOR EACH ROW
    WHEN (OLD.owner_group_id IS DISTINCT FROM NEW.owner_group_id)
    EXECUTE FUNCTION public.epigraph_owner_immutable_guard();

-- ===================================================================
-- 2. WHO OWNS AND SEES A RESOLUTION
-- ===================================================================
-- All named claims public: public, owned by the group that owns the claim
-- decided about. Private in ONE group: that group. Private in two: no row, for
-- no single owner group means "can read both".
CREATE FUNCTION public.epigraph_resolution_home(p_named uuid[], p_settled uuid)
RETURNS TABLE (o_owner uuid, o_visibility character varying(16))
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_private uuid[];
BEGIN
    SELECT array_agg(DISTINCT c.owner_group_id) INTO v_private
      FROM public.claims c
     WHERE c.id = ANY (p_named) AND c.visibility IS DISTINCT FROM 'public';
    IF v_private IS NULL THEN
        RETURN QUERY SELECT c.owner_group_id, 'public'::character varying(16)
                       FROM public.claims c WHERE c.id = p_settled;
    ELSIF cardinality(v_private) = 1 THEN
        RETURN QUERY SELECT v_private[1], 'group'::character varying(16);
    END IF;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_resolution_home(uuid[], uuid) FROM PUBLIC;

-- Whether this session can read a claim: row security's own rule, asked by
-- definers that see past it.
CREATE FUNCTION public.epigraph_resolution_readable(p_claim uuid)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (SELECT 1 FROM public.claims c
                    WHERE c.id = p_claim
                      AND (public.epigraph_bypass()
                           OR c.visibility = 'public'
                           OR c.owner_group_id = ANY (public.epigraph_session_groups())))
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_resolution_readable(uuid) FROM PUBLIC;

-- ===================================================================
-- 3. WHICH RESOLUTION IS IN FORCE
-- ===================================================================
-- `_subject` and `_answer` call each other: whether a resolution stands
-- depends on the challenges on it, whose answers are resolutions too, one
-- level up. RSV03 bounds the levels.
--
-- p_key's resolution in force (NULL: none), and the undecided ones: those that
-- may still replace it without anybody taking back an answer. From the latest
-- one that met nothing in its way, a challenge that is accepted leads to the
-- resolution it was filed for (or, in a conflict between the two, was decided
-- for); the first of those that itself stands is in force. A challenge that
-- is still open leads to an undecided one, unless the same resolution has
-- already lost to the one in force.
CREATE FUNCTION public.epigraph_resolution_subject(p_key text)
RETURNS TABLE (o_in_force uuid, o_undecided uuid[])
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_root uuid; v_cur uuid; v_to uuid; a record; v_out boolean; v_won uuid[];
        v_todo uuid[]; v_seen uuid[] := '{}'; v_stands uuid[] := '{}'; v_next jsonb := '{}';
BEGIN
    o_undecided := '{}';
    SELECT r.resolution_claim_id INTO v_root
      FROM public.claim_resolutions r
     WHERE r.subject_key = p_key AND r.opens
     ORDER BY r.seq DESC LIMIT 1;
    IF NOT FOUND THEN
        RETURN NEXT;
        RETURN;
    END IF;
    v_todo := ARRAY[v_root];
    WHILE cardinality(v_todo) > 0 LOOP
        v_cur := v_todo[1];
        v_todo := v_todo[2:];
        CONTINUE WHEN v_cur = ANY (v_seen);
        v_seen := v_seen || v_cur;
        v_out := false;
        v_won := '{}';
        -- Every challenge on it, also one whose row a seal has deleted.
        FOR a IN SELECT x.o_state, x.o_winner, f.resolution_claim_id AS filer
                   FROM (SELECT ch.id FROM public.challenges ch WHERE ch.claim_id = v_cur
                         UNION SELECT r.decided_challenge_id FROM public.claim_resolutions r
                                WHERE r.settled_claim_id = v_cur
                         UNION SELECT r.filed_ids[array_position(r.challenged_ids, v_cur)]
                                 FROM public.claim_resolutions r
                                WHERE r.challenged_ids @> ARRAY[v_cur]) ch
                  CROSS JOIN LATERAL public.epigraph_resolution_answer(ch.id) x
                   LEFT JOIN public.claim_resolutions f
                          ON f.filed_ids @> ARRAY[ch.id] AND f.subject_key = p_key
                  WHERE x.o_state IN ('accepted', 'pending', 'under_review')
                  ORDER BY x.o_at NULLS LAST, ch.id LOOP
            v_to := COALESCE(a.filer, (SELECT r.resolution_claim_id
                                         FROM public.claim_resolutions r
                                        WHERE r.resolution_claim_id = a.o_winner
                                          AND r.subject_key = p_key));
            IF a.o_state = 'accepted' THEN
                v_out := true;
                IF v_to IS NOT NULL THEN v_won := v_won || v_to; END IF;
            END IF;
            IF v_to IS NOT NULL THEN v_todo := v_todo || v_to; END IF;
        END LOOP;
        v_next := v_next || jsonb_build_object(v_cur::text, to_jsonb(v_won));
        IF NOT v_out THEN v_stands := v_stands || v_cur; END IF;
    END LOOP;

    v_todo := ARRAY[v_root];
    v_seen := '{}';
    WHILE cardinality(v_todo) > 0 LOOP
        v_cur := v_todo[1];
        v_todo := v_todo[2:];
        CONTINUE WHEN v_cur = ANY (v_seen);
        v_seen := v_seen || v_cur;
        IF v_cur = ANY (v_stands) THEN
            o_in_force := v_cur;
            EXIT;
        END IF;
        v_todo := ARRAY(SELECT e.v::uuid
                          FROM jsonb_array_elements_text(v_next -> v_cur::text)
                               WITH ORDINALITY e(v, n) ORDER BY e.n) || v_todo;
    END LOOP;
    SELECT COALESCE(array_agg(r.resolution_claim_id ORDER BY r.seq), '{}') INTO o_undecided
      FROM public.claim_resolutions r
     WHERE r.resolution_claim_id = ANY (v_stands)
       AND r.resolution_claim_id IS DISTINCT FROM o_in_force
       AND NOT EXISTS (
           SELECT 1 FROM public.epigraph_resolution_answer(
                             r.filed_ids[array_position(r.challenged_ids, o_in_force)]) x
            WHERE x.o_state = 'rejected');
    RETURN NEXT;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_resolution_subject(text) FROM PUBLIC;

-- The state of a challenge as its resolutions give it (the row's own state
-- when it has none), the resolution that gives it and since when, and, in a
-- conflict, the claim it was decided for.
--
-- A challenge with a subject of its own is answered there. Otherwise it may be
-- one side of a conflict: accepted when the resolution in force decided
-- against its claim, open again while an undecided one does, else rejected.
CREATE FUNCTION public.epigraph_resolution_answer(p_challenge uuid)
RETURNS TABLE (o_state text, o_at timestamptz, o_resolution uuid, o_winner uuid)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_side uuid; v_key text; v_kind text; s record; f record;
BEGIN
    SELECT ch.state, COALESCE(ch.resolved_at, ch.created_at), ch.claim_id
      INTO o_state, o_at, v_side
      FROM public.challenges ch WHERE ch.id = p_challenge;
    o_state := COALESCE(o_state, 'pending');
    SELECT r.subject_key, r.subject_kind, COALESCE(v_side, r.settled_claim_id)
      INTO v_key, v_kind, v_side
      FROM public.claim_resolutions r
     WHERE r.subject_key = 'challenge:' || p_challenge::text
        OR r.decided_challenge_id = p_challenge
        OR r.taken_over_ids @> ARRAY[p_challenge]
     ORDER BY r.subject_kind, r.seq LIMIT 1;
    IF NOT FOUND OR o_state = 'withdrawn' THEN
        RETURN NEXT;
        RETURN;
    END IF;
    SELECT * INTO s FROM public.epigraph_resolution_subject(v_key);
    IF s.o_in_force IS NULL THEN
        o_state := 'under_review';
        o_at := NULL;
        RETURN NEXT;
        RETURN;
    END IF;
    SELECT r.* INTO f FROM public.claim_resolutions r WHERE r.resolution_claim_id = s.o_in_force;
    IF v_kind = 'challenge' OR f.settled_claim_id = v_side THEN
        o_state := f.verdict;
    ELSIF EXISTS (SELECT 1 FROM public.claim_resolutions r
                   WHERE r.resolution_claim_id = ANY (s.o_undecided)
                     AND r.settled_claim_id = v_side AND r.verdict = 'accepted') THEN
        o_state := 'pending';
    ELSE
        o_state := 'rejected';
    END IF;
    IF o_state = 'pending' THEN
        o_at := NULL;
    ELSE
        o_at := f.created_at;
        o_resolution := f.resolution_claim_id;
        IF v_kind = 'conflict' AND o_state = 'accepted' THEN o_winner := f.winner_id; END IF;
    END IF;
    RETURN NEXT;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_resolution_answer(uuid) FROM PUBLIC;

-- What a reader is told about resolution claims: whether each is in force,
-- whether a challenge on it is open, and whether its own author settled a
-- dispute it was a party to. Each subject is worked out once. No row for a
-- claim the session cannot read, as for one that is no resolution.
CREATE FUNCTION public.epigraph_resolution_statuses(p_resolutions uuid[])
RETURNS TABLE (o_resolution uuid, o_in_force boolean, o_disputed boolean,
               o_settled_own_dispute boolean)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    WITH mine AS MATERIALIZED (
        SELECT r.resolution_claim_id AS id, r.subject_key, r.filed_ids, c.agent_id
          FROM public.claim_resolutions r
          JOIN public.claims c ON c.id = r.resolution_claim_id
         WHERE r.resolution_claim_id = ANY (p_resolutions)
           AND public.epigraph_resolution_readable(r.resolution_claim_id)),
    subjects AS MATERIALIZED (
        SELECT k.subject_key, s.o_in_force
          FROM (SELECT DISTINCT m.subject_key FROM mine m) k
         CROSS JOIN LATERAL public.epigraph_resolution_subject(k.subject_key) s),
    party AS MATERIALIZED (
        SELECT m.id, m.agent_id, ch.id AS challenge_id, ch.claim_id = m.id AS on_it
          FROM mine m
          JOIN public.challenges ch ON ch.claim_id = m.id OR ch.id = ANY (m.filed_ids)),
    answers AS MATERIALIZED (
        SELECT p.challenge_id, a.o_state, d.agent_id
          FROM (SELECT DISTINCT challenge_id FROM party) p
         CROSS JOIN LATERAL public.epigraph_resolution_answer(p.challenge_id) a
          LEFT JOIN public.claims d ON d.id = a.o_resolution)
    SELECT m.id, s.o_in_force IS NOT DISTINCT FROM m.id,
           EXISTS (SELECT 1 FROM party p JOIN answers a USING (challenge_id)
                    WHERE p.id = m.id AND p.on_it AND a.o_state IN ('pending', 'under_review')),
           EXISTS (SELECT 1 FROM party p JOIN answers a USING (challenge_id)
                    WHERE p.id = m.id AND a.agent_id = m.agent_id)
      FROM mine m JOIN subjects s USING (subject_key)
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_resolution_statuses(uuid[]) FROM PUBLIC;

-- p_claims, the claims they are about when they are resolutions, and so on
-- down: each with its subject (NULL: an ordinary claim) and level.
CREATE FUNCTION public.epigraph_resolution_lineage(p_claims uuid[])
RETURNS TABLE (o_claim uuid, o_key text, o_level integer)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    WITH RECURSIVE down(id) AS (
        SELECT n FROM unnest(p_claims) n WHERE n IS NOT NULL
        UNION
        SELECT x.id FROM down
          JOIN public.claim_resolutions r ON r.resolution_claim_id = down.id
         CROSS JOIN LATERAL (VALUES (r.claim_lo), (r.claim_hi)) x(id)
         WHERE x.id IS NOT NULL)
    SELECT d.id, r.subject_key, COALESCE(r.level, 0)
      FROM down d LEFT JOIN public.claim_resolutions r ON r.resolution_claim_id = d.id
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_resolution_lineage(uuid[]) FROM PUBLIC;

-- One lock per claim of that lineage that the session can read, in id order,
-- held to the end of the transaction. Two acts on what both sessions can
-- settle share at least the claim they settle, so they take turns; acts about
-- different claims do not meet. A claim the session cannot read is not locked:
-- a wait would tell that somebody is at work on it. Two sessions that each
-- read only the other side of a conflict therefore do not wait here; they meet
-- on the challenge rows, which `epigraph_resolution_project` locks by id and
-- then works out again. No row is locked while one of these is waited for.
CREATE FUNCTION public.epigraph_resolution_lock(p_claims uuid[])
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_root uuid;
BEGIN
    FOR v_root IN SELECT l.o_claim FROM public.epigraph_resolution_lineage(p_claims) l
                   WHERE public.epigraph_resolution_readable(l.o_claim)
                   ORDER BY l.o_claim LOOP
        PERFORM pg_advisory_xact_lock(hashtextextended('claim_resolutions:' || v_root::text, 461));
    END LOOP;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_resolution_lock(uuid[]) FROM PUBLIC;

-- The same for the claim a challenge is on, before the challenger withdraws
-- it. Nothing is locked, or told, for a challenge the session cannot read.
CREATE FUNCTION public.epigraph_resolution_lock_challenge(p_challenge uuid)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_claim uuid;
BEGIN
    SELECT ch.claim_id INTO v_claim FROM public.challenges ch WHERE ch.id = p_challenge;
    IF FOUND AND public.epigraph_resolution_readable(v_claim) THEN
        PERFORM public.epigraph_resolution_lock(ARRAY[v_claim]);
    END IF;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_resolution_lock_challenge(uuid) FROM PUBLIC;

-- ===================================================================
-- 4. BEGIN: WHO MAY RESOLVE, AND WHAT THIS RESOLUTION WILL BE
-- ===================================================================
-- Either p_challenge, or p_claim_a, p_claim_b and p_winner. Refuses exactly
-- what `epigraph_resolve_challenge` refuses, with its codes, and:
--   RSV03 (55000) too many levels of resolutions about resolutions, or too
--        many undecided ones at once;
--   RSV04 (55000) `under_review` on a challenge that has a resolution claim:
--        it would put aside a recorded answer without a claim saying so.
--
-- WHICH SUBJECT, when a challenge shows a conflict's answer:
--   * once it has a subject of its own (`challenge:<id>`), that one, always,
--     and that one decides the challenge's state;
--   * else the conflict, for a session that can read both claims and the
--     answer in force;
--   * else its own subject, opened now.
-- So a writer of a claim's group can always answer a challenge on that claim.
-- The same holds for a conflict named by its two claims: when its answer in
-- force is one the session cannot read, the losing claim's side gets a
-- challenge and a subject of its own. The caller is told no more than it could
-- already see, and the unreadable answer is neither changed nor challenged.
CREATE FUNCTION public.epigraph_resolution_begin(
    p_challenge uuid, p_claim_a uuid, p_claim_b uuid, p_winner uuid, p_verdict text)
RETURNS TABLE (o_kind text, o_key text, o_lo uuid, o_hi uuid, o_settled uuid, o_winner uuid,
               o_verdict text, o_decided uuid, o_seq integer, o_in_force uuid, o_opens boolean,
               o_challenges uuid[], o_level integer, o_own_home boolean,
               o_owner uuid, o_visibility character varying(16))
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_state text; v_settled_owner uuid; v_named uuid[]; v_n integer; s record;
        v_other uuid; v_answered boolean := false; v_roots uuid[];
BEGIN
    IF public.epigraph_principal_id() IS NULL THEN
        RAISE EXCEPTION 'CR01: a resolution needs a session principal to name as the resolver; '
            'nothing was written' USING ERRCODE = '42501';
    END IF;
    IF public.epigraph_is_elevated() THEN
        RAISE EXCEPTION 'CR05: an elevated session writes no challenge; nothing was written'
            USING ERRCODE = '42501';
    END IF;

    IF p_challenge IS NOT NULL THEN
        SELECT ch.claim_id INTO o_settled FROM public.challenges ch WHERE ch.id = p_challenge;
        v_named := ARRAY[o_settled];
        SELECT CASE WHEN r.claim_lo = o_settled THEN r.claim_hi ELSE r.claim_lo END INTO v_other
          FROM public.claim_resolutions r
         WHERE r.subject_kind = 'conflict'
           AND (r.decided_challenge_id = p_challenge OR r.taken_over_ids @> ARRAY[p_challenge])
         LIMIT 1;
        v_answered := FOUND;
    ELSE
        IF p_claim_a IS NULL OR p_claim_b IS NULL OR p_claim_a = p_claim_b
           OR p_winner IS NULL OR p_winner NOT IN (p_claim_a, p_claim_b)
           OR p_verdict IS DISTINCT FROM 'accepted' THEN
            RAISE EXCEPTION 'CR04: a conflict is settled by naming one of two different claims '
                'as the winner; nothing was written' USING ERRCODE = '22023';
        END IF;
        v_named := ARRAY[p_claim_a, p_claim_b];
        v_other := p_winner;
        o_settled := CASE WHEN p_winner = p_claim_a THEN p_claim_b ELSE p_claim_a END;
    END IF;

    -- Readable before anything is locked, so a caller never waits on, or
    -- learns of, a row it cannot read. Missing and unreadable are one answer.
    FOR v_n IN 1..2 LOOP
        IF NOT (SELECT bool_and(public.epigraph_resolution_readable(n)) FROM unnest(v_named) n) THEN
            RAISE EXCEPTION 'CR02: challenge not found' USING ERRCODE = 'P0002';
        END IF;
        IF v_other IS NOT NULL AND NOT public.epigraph_resolution_readable(v_other) THEN
            v_other := NULL;
        END IF;
        IF v_n = 1 THEN
            -- The ordinary claims at the bottom that the session can read then
            -- keep their tenancy, and with them the resolutions that follow
            -- them (section 6), until this transaction ends. Rows by id, after
            -- the locks. A resolution kept to one side follows only that
            -- side's claim. One that its author's own group holds may move
            -- meanwhile with a claim out of sight; what is written about it
            -- then stays in that group.
            PERFORM public.epigraph_resolution_lock(v_named || v_other);
            SELECT array_agg(l.o_claim) INTO v_roots
              FROM public.epigraph_resolution_lineage(v_named || v_other) l
             WHERE l.o_key IS NULL AND public.epigraph_resolution_readable(l.o_claim);
            PERFORM 1 FROM public.claims c
             WHERE c.id = ANY (v_roots) ORDER BY c.id FOR SHARE OF c;
        END IF;
    END LOOP;

    SELECT c.owner_group_id INTO v_settled_owner FROM public.claims c WHERE c.id = o_settled;
    IF NOT (v_settled_owner = ANY (public.epigraph_writable_groups())) THEN
        RAISE EXCEPTION 'new row violates row-level security policy for table "challenges"'
            USING ERRCODE = '42501',
                  DETAIL = 'CR03: only a writer of the challenged claim''s owning group sets '
                           'a challenge''s resolution status';
    END IF;
    IF p_challenge IS NOT NULL THEN
        SELECT ch.state INTO v_state FROM public.challenges ch
         WHERE ch.id = p_challenge FOR UPDATE OF ch;
        IF v_state = 'withdrawn' THEN
            RAISE EXCEPTION 'CR06: the challenger withdrew this challenge; a withdrawn challenge '
                'takes no resolution status; nothing was written' USING ERRCODE = '55000';
        END IF;
    END IF;
    IF p_verdict IS NULL OR p_verdict NOT IN ('under_review', 'accepted', 'rejected') THEN
        RAISE EXCEPTION 'CR04: % is not a resolution status (under_review, accepted, '
            'rejected); nothing was written', COALESCE(p_verdict, 'NULL')
            USING ERRCODE = '22023';
    END IF;

    -- The subject.
    o_own_home := false;
    o_key := 'challenge:' || p_challenge::text;
    IF v_other IS NOT NULL AND NOT EXISTS (
           SELECT 1 FROM public.claim_resolutions r WHERE r.subject_key = o_key) THEN
        o_kind := 'conflict';
        o_lo := LEAST(o_settled, v_other);
        o_hi := GREATEST(o_settled, v_other);
        o_key := 'conflict:' || o_lo::text || ':' || o_hi::text;
        SELECT * INTO s FROM public.epigraph_resolution_subject(o_key);
        IF s.o_in_force IS NOT NULL
           AND NOT public.epigraph_resolution_readable(s.o_in_force) THEN
            o_kind := NULL;
        END IF;
    END IF;
    IF o_kind IS NULL THEN
        o_kind := 'challenge';
        o_lo := o_settled;
        o_hi := NULL;
        o_decided := p_challenge;
        IF p_challenge IS NULL THEN
            o_own_home := true;
            o_winner := p_winner;
            SELECT r.decided_challenge_id INTO o_decided
              FROM public.claim_resolutions r JOIN public.challenges ch
                ON ch.id = r.decided_challenge_id AND ch.state <> 'withdrawn'
             WHERE r.subject_kind = 'challenge' AND r.settled_claim_id = o_settled
               AND r.winner_id = p_winner
             ORDER BY r.created_at DESC LIMIT 1;
        END IF;
        o_key := 'challenge:' || o_decided::text;
        SELECT * INTO s FROM public.epigraph_resolution_subject(o_key);
    ELSE
        o_decided := p_challenge;
        o_winner := CASE WHEN p_verdict = 'accepted' THEN v_other END;
        IF p_challenge IS NULL THEN
            -- The losing side's challenge: the conflict's own, or one that was
            -- accepted for this winner before 461. Never one that is answered
            -- on its own, or that is gone.
            SELECT ch.id INTO o_decided FROM public.challenges ch
             WHERE ch.claim_id = o_settled AND ch.state <> 'withdrawn'
               AND NOT EXISTS (SELECT 1 FROM public.claim_resolutions r
                                WHERE r.subject_key = 'challenge:' || ch.id::text)
               AND (EXISTS (SELECT 1 FROM public.claim_resolutions r
                             WHERE r.subject_key = o_key
                               AND (r.decided_challenge_id = ch.id
                                    OR r.taken_over_ids @> ARRAY[ch.id]))
                    OR (ch.state = 'accepted'
                        AND ch.resolution_details ->> 'winner_id' = v_other::text
                        AND NOT EXISTS (SELECT 1 FROM public.claim_resolutions r
                                         WHERE r.decided_challenge_id = ch.id
                                            OR r.taken_over_ids @> ARRAY[ch.id])))
             ORDER BY ch.created_at, ch.id LIMIT 1;
        END IF;
    END IF;
    IF p_verdict = 'under_review'
       AND (v_answered OR EXISTS (SELECT 1 FROM public.claim_resolutions r
                                   WHERE r.subject_key = o_key)) THEN
        RAISE EXCEPTION 'RSV04: this challenge has a resolution claim; challenge that claim to '
            'reopen it; nothing was written' USING ERRCODE = '55000';
    END IF;

    -- What it competes with: the resolution in force and every undecided one.
    -- One in force that the session cannot read is set aside, not challenged:
    -- it was made about this same claim, and this session's group owns the
    -- claim now.
    o_opens := s.o_in_force IS NULL OR NOT public.epigraph_resolution_readable(s.o_in_force);
    o_in_force := CASE WHEN NOT o_opens THEN s.o_in_force END;
    SELECT COALESCE(array_agg(u.id ORDER BY u.n), '{}') INTO o_challenges
      FROM unnest(o_in_force || s.o_undecided) WITH ORDINALITY u(id, n)
     WHERE u.id IS NOT NULL AND public.epigraph_resolution_readable(u.id);
    SELECT 1 + max(l.o_level) INTO o_level
      FROM public.epigraph_resolution_lineage(ARRAY[o_lo, o_hi]) l;
    IF p_verdict <> 'under_review' AND o_level > 12 THEN
        RAISE EXCEPTION 'RSV03: this would be a resolution about a resolution % levels deep; '
            'resolve the first challenge or conflict again instead, which starts afresh; '
            'nothing was written', o_level USING ERRCODE = '55000';
    END IF;
    IF p_verdict <> 'under_review' AND cardinality(o_challenges) > 32 THEN
        RAISE EXCEPTION 'RSV03: % resolutions of this are still undecided; settle some of the '
            'challenges between them first; nothing was written', cardinality(o_challenges)
            USING ERRCODE = '55000';
    END IF;

    -- Where it lives. A home the session cannot write, or none, leaves the
    -- settled claim's own group, which it can.
    IF NOT o_own_home THEN
        SELECT h.o_owner, h.o_visibility INTO o_owner, o_visibility
          FROM public.epigraph_resolution_home(ARRAY[o_lo, o_hi], o_settled) h;
        o_own_home := o_owner IS NULL
            OR NOT (o_owner = ANY (public.epigraph_writable_groups()));
    END IF;
    IF o_own_home THEN
        o_owner := v_settled_owner;
        o_visibility := 'group';
    END IF;
    SELECT COALESCE(max(r.seq), 0) + 1 INTO o_seq
      FROM public.claim_resolutions r WHERE r.subject_key = o_key;
    o_verdict := p_verdict;
    RETURN NEXT;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_resolution_begin(uuid, uuid, uuid, uuid, text)
    FROM PUBLIC;

-- ===================================================================
-- 5. RECORD
-- ===================================================================
-- Write each challenge row p_keys answer as `epigraph_resolution_answer` gives
-- it, with the resolver, time and details of the resolution in force, so a
-- reader of `challenges` alone is never told an answer that no longer stands.
-- A conflict's challenge is read by people who may not read the other claim,
-- so it carries no details.
CREATE FUNCTION public.epigraph_resolution_project(p_keys text[])
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE ch record; a record; v_by uuid; v_details jsonb; v_kind text; v_ids uuid[];
BEGIN
    SELECT array_agg(i.id) INTO v_ids
      FROM (SELECT r.decided_challenge_id FROM public.claim_resolutions r
             WHERE r.subject_key = ANY (p_keys)
            UNION
            SELECT unnest(r.taken_over_ids) FROM public.claim_resolutions r
             WHERE r.subject_key = ANY (p_keys)) i(id);
    -- Lock every row, then read them in a statement of its own. A row that
    -- another act changed while this one waited can drop out of the query that
    -- waited for it, and would keep that act's answer.
    PERFORM 1 FROM public.challenges x WHERE x.id = ANY (v_ids) ORDER BY x.id FOR UPDATE;
    FOR ch IN SELECT x.* FROM public.challenges x
               WHERE x.id = ANY (v_ids) AND x.state <> 'withdrawn' ORDER BY x.id LOOP
        SELECT * INTO a FROM public.epigraph_resolution_answer(ch.id);
        SELECT c.agent_id, r.details, r.subject_kind INTO v_by, v_details, v_kind
          FROM public.claim_resolutions r JOIN public.claims c ON c.id = r.resolution_claim_id
         WHERE r.resolution_claim_id = a.o_resolution;
        IF v_kind IS DISTINCT FROM 'challenge' THEN v_details := NULL; END IF;
        CONTINUE WHEN (ch.state, ch.resolved_by, ch.resolved_at, ch.resolution_details)
                      IS NOT DISTINCT FROM (a.o_state, v_by, a.o_at, v_details);
        UPDATE public.challenges x
           SET state = a.o_state, resolved_by = v_by, resolved_at = a.o_at,
               resolution_details = v_details
         WHERE x.id = ch.id;
        INSERT INTO public.security_events (event_type, agent_id, success, details)
        VALUES ('challenges.claim_owner_resolution', public.epigraph_principal_id(), true,
                jsonb_build_object(
                    'challenge_id',             ch.id,
                    'claim_id',                 ch.claim_id,
                    'challenge_owner_group_id', ch.owner_group_id,
                    'writer_owned',             ch.writer_owned,
                    'state_before',             ch.state,
                    'state_after',              a.o_state,
                    'resolver_agent_id',        v_by,
                    'resolution_claim_id',      a.o_resolution,
                    'migration',                461));
    END LOOP;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_resolution_project(text[]) FROM PUBLIC;

-- p_resolution: the claim the caller just wrote. p_filed: the pending
-- challenges the caller just filed, one on each of `begin`'s o_challenges in
-- that order, then one on the losing claim when `begin` gave no o_decided.
-- Everything else is decided again here, so nothing `begin` answered is
-- trusted. Refuses, writing nothing:
--   RSV01 (42501) the words are for readers who may not be able to read the
--        other claim of the conflict, and give its id;
--   RSV02 (42501) it would change which resolution of ANOTHER subject stands,
--        and the session does not write the group of the claim that one is
--        about: a dispute decides no more than its judge could. The message
--        names no other claim, which the session may not be able to read;
--   RSV05 (42501) the claim or a challenge is not what this resolution calls
--        for.
CREATE FUNCTION public.epigraph_resolution_record(
    p_resolution uuid, p_challenge uuid, p_claim_a uuid, p_claim_b uuid, p_winner uuid,
    p_verdict text, p_filed uuid[], p_details jsonb)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_me uuid := public.epigraph_principal_id();
        b record; k record; v_on uuid[]; v_prior jsonb; v_decided uuid; v_key text;
        v_taken uuid[] := '{}'; v_hidden uuid; v_before jsonb := '{}'; v_keys text[]; v_now uuid;
BEGIN
    IF p_verdict IS NULL OR p_verdict NOT IN ('accepted', 'rejected') THEN
        RAISE EXCEPTION 'CR04: % is not a decision (accepted, rejected); nothing was written',
            COALESCE(p_verdict, 'NULL') USING ERRCODE = '22023';
    END IF;
    SELECT * INTO b FROM public.epigraph_resolution_begin(
        p_challenge, p_claim_a, p_claim_b, p_winner, p_verdict);
    IF NOT EXISTS (SELECT 1 FROM public.claims c
                    WHERE c.id = p_resolution AND c.agent_id = v_me
                      AND c.owner_group_id = b.o_owner AND c.visibility = b.o_visibility
                      AND 'resolution' = ANY (c.labels) AND COALESCE(c.is_current, true))
       OR EXISTS (SELECT 1 FROM public.claim_resolutions r
                   WHERE r.resolution_claim_id = p_resolution) THEN
        RAISE EXCEPTION 'RSV05: claim % is not a new resolution claim by this resolver in the '
            'group this resolution belongs to; nothing was written', p_resolution
            USING ERRCODE = '42501';
    END IF;
    v_on := b.o_challenges || CASE WHEN b.o_decided IS NULL THEN b.o_settled END;
    v_on := array_remove(v_on, NULL);
    IF cardinality(v_on) <> cardinality(COALESCE(p_filed, '{}'))
       OR (SELECT count(DISTINCT ch.id)
             FROM unnest(v_on, p_filed) f(claim, filed)
             JOIN public.challenges ch ON ch.id = f.filed AND ch.claim_id = f.claim
            WHERE ch.challenger_id = v_me AND ch.state = 'pending'
              AND NOT EXISTS (SELECT 1 FROM public.claim_resolutions r
                               WHERE r.filed_ids @> ARRAY[ch.id]
                                  OR r.decided_challenge_id = ch.id)) <> cardinality(v_on) THEN
        RAISE EXCEPTION 'RSV05: this resolution files one new challenge of its own on each '
            'resolution it competes with, and on the losing claim when that has none, and '
            'nothing else; nothing was written' USING ERRCODE = '42501';
    END IF;
    IF b.o_own_home THEN
        v_hidden := COALESCE(b.o_winner, CASE WHEN b.o_settled = b.o_lo THEN b.o_hi
                                              ELSE b.o_lo END);
        IF EXISTS (SELECT 1 FROM (
                       SELECT to_jsonb(c)::text FROM public.claims c WHERE c.id = p_resolution
                       UNION ALL SELECT to_jsonb(e)::text FROM public.evidence e
                                  WHERE e.claim_id = p_resolution
                       UNION ALL SELECT to_jsonb(t)::text FROM public.reasoning_traces t
                                  WHERE t.claim_id = p_resolution
                       UNION ALL SELECT to_jsonb(ch)::text FROM public.challenges ch
                                  WHERE ch.id = ANY (p_filed)
                       UNION ALL SELECT p_details::text) w(t)
                    WHERE strpos(replace(lower(w.t), '-', ''),
                                 replace(v_hidden::text, '-', '')) > 0) THEN
            RAISE EXCEPTION 'RSV01: this resolution is kept where people who cannot read the '
                'other claim may read it; give the reasons without that claim''s id; nothing '
                'was written' USING ERRCODE = '42501';
        END IF;
    END IF;
    v_decided := COALESCE(b.o_decided, p_filed[cardinality(p_filed)]);
    v_key := COALESCE(b.o_key, 'challenge:' || v_decided::text);

    -- Answers from before 461 that this one now stands beside: the row itself,
    -- and for a conflict every challenge accepted on either side for the
    -- other. Kept as they were in prior_decision; no claim is written for
    -- them.
    SELECT array_agg(ch.id ORDER BY ch.created_at, ch.id),
           jsonb_agg(jsonb_build_object('challenge_id', ch.id, 'claim_id', ch.claim_id,
                                        'state', ch.state,
                                        'resolved_by', ch.resolved_by,
                                        'resolved_at', ch.resolved_at,
                                        'resolution_details', ch.resolution_details)
                     ORDER BY ch.created_at, ch.id)
      INTO v_taken, v_prior
      FROM public.challenges ch
     WHERE ch.state IN ('accepted', 'rejected')
       AND NOT EXISTS (SELECT 1 FROM public.claim_resolutions r
                        WHERE r.decided_challenge_id = ch.id
                           OR r.taken_over_ids @> ARRAY[ch.id])
       AND (ch.id = v_decided
            OR (b.o_kind = 'conflict' AND ch.state = 'accepted'
                AND ch.claim_id IN (b.o_lo, b.o_hi)
                AND ch.resolution_details ->> 'winner_id' =
                    CASE WHEN ch.claim_id = b.o_lo THEN b.o_hi ELSE b.o_lo END::text));

    -- What stands now in every subject this one could reach.
    SELECT array_agg(DISTINCT l.o_key) INTO v_keys
      FROM public.epigraph_resolution_lineage(ARRAY[b.o_lo, b.o_hi]) l WHERE l.o_key IS NOT NULL;
    SELECT COALESCE(jsonb_object_agg(u.key, s.o_in_force), '{}') INTO v_before
      FROM unnest(v_keys) u(key) CROSS JOIN LATERAL public.epigraph_resolution_subject(u.key) s;

    INSERT INTO public.claim_resolutions (
        resolution_claim_id, subject_kind, subject_key, claim_lo, claim_hi, settled_claim_id,
        winner_id, verdict, decided_challenge_id, taken_over_ids, seq, challenged_ids, filed_ids,
        opens, level, own_home, details, prior_decision, owner_group_id, visibility)
    VALUES (p_resolution, b.o_kind, v_key, b.o_lo, b.o_hi, b.o_settled, b.o_winner, p_verdict,
            v_decided,
            CASE WHEN b.o_kind = 'conflict' THEN COALESCE(v_taken, '{}') ELSE '{}' END,
            b.o_seq, b.o_challenges,
            COALESCE(p_filed[:cardinality(b.o_challenges)], '{}'),
            b.o_opens, b.o_level, b.o_own_home, p_details, v_prior, b.o_owner, b.o_visibility);

    FOR k IN SELECT u.key, (v_before ->> u.key)::uuid AS was FROM unnest(v_keys) u(key) LOOP
        SELECT s.o_in_force INTO v_now FROM public.epigraph_resolution_subject(k.key) s;
        IF v_now IS DISTINCT FROM k.was AND NOT EXISTS (
               SELECT 1 FROM public.claim_resolutions r
                 JOIN public.claims c ON c.id = r.settled_claim_id
                WHERE r.resolution_claim_id = COALESCE(k.was, v_now)
                  AND c.owner_group_id = ANY (public.epigraph_writable_groups())) THEN
            RAISE EXCEPTION 'RSV02: this session cannot give this dispute that answer; '
                'nothing was written' USING ERRCODE = '42501';
        END IF;
    END LOOP;
    PERFORM public.epigraph_resolution_project(v_key || v_keys);
    INSERT INTO public.security_events (event_type, agent_id, success, details)
    VALUES ('challenges.resolution_claim', v_me, true,
            jsonb_build_object(
                'resolution_claim_id',  p_resolution,
                'subject_kind',         b.o_kind,
                'decided_challenge_id', v_decided,
                'settled_claim_id',     b.o_settled,
                'verdict',              p_verdict,
                'seq',                  b.o_seq,
                'challenged_ids',       b.o_challenges,
                'filed_ids',            COALESCE(p_filed, '{}'),
                'owner_group_id',       b.o_owner,
                'resolver_agent_id',    v_me,
                'migration',            461));
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_resolution_record(
    uuid, uuid, uuid, uuid, uuid, text, uuid[], jsonb) FROM PUBLIC;

-- 168's body on the path `pg_catalog, pg_temp` (every name in it is qualified),
-- and one check more: a challenge a resolution claim answers is answered again
-- only by another one. A binary older than 461 would otherwise overwrite the
-- row and leave the record saying something else.
CREATE OR REPLACE FUNCTION public.epigraph_resolve_challenge(
    p_challenge uuid, p_state text, p_details jsonb)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_principal uuid := public.epigraph_principal_id();
        v_claim uuid; v_claim_owner uuid; v_claim_vis character varying(16);
        v_row_owner uuid; v_writer_owned boolean; v_before character varying(20);
BEGIN
    IF v_principal IS NULL THEN
        RAISE EXCEPTION 'CR01: setting a challenge''s resolution status needs a session '
            'principal (epigraph.principal_id) to name as the resolver; nothing was written'
            USING ERRCODE = '42501';
    END IF;
    IF public.epigraph_is_elevated() THEN
        RAISE EXCEPTION 'CR05: an elevated session writes no challenge; nothing was written'
            USING ERRCODE = '42501';
    END IF;
    -- The CLAIM first, and only if this session can read it: the readability
    -- predicate is in the WHERE, so a caller that cannot read the claim locks
    -- nothing and never waits on a hidden row (a wait would tell a hidden id
    -- from a random one). FOR SHARE holds the claim's tenancy (owner,
    -- visibility) still until the write commits, so the CR03 check and the
    -- UPDATE see the same claim; claim before challenge is the order arm (d)'s
    -- propagation takes (the claims row, then its challenges).
    SELECT c.id, c.owner_group_id, c.visibility
      INTO v_claim, v_claim_owner, v_claim_vis
      FROM public.claims c
     WHERE c.id = (SELECT ch.claim_id FROM public.challenges ch WHERE ch.id = p_challenge)
       AND (c.visibility = 'public' OR c.owner_group_id = ANY (public.epigraph_session_groups()))
       FOR SHARE OF c;
    IF FOUND THEN
        SELECT ch.owner_group_id, ch.writer_owned, ch.state
          INTO v_row_owner, v_writer_owned, v_before
          FROM public.challenges ch
         WHERE ch.id = p_challenge AND ch.claim_id = v_claim
           FOR UPDATE OF ch;
    END IF;
    -- Not found and not readable give the SAME answer: no existence oracle.
    IF NOT FOUND THEN
        RAISE EXCEPTION 'CR02: challenge not found' USING ERRCODE = 'P0002';
    END IF;
    IF NOT (v_claim_owner = ANY (public.epigraph_writable_groups())) THEN
        RAISE EXCEPTION 'new row violates row-level security policy for table "challenges"'
            USING ERRCODE = '42501',
                  DETAIL = 'CR03: only a writer of the challenged claim''s owning group sets '
                           'a challenge''s resolution status';
    END IF;
    -- After CR02/CR03, so a non-reader learns nothing of a hidden row's state.
    IF v_before = 'withdrawn' THEN
        RAISE EXCEPTION 'CR06: the challenger withdrew this challenge; a withdrawn challenge '
            'takes no resolution status; nothing was written'
            USING ERRCODE = '55000';
    END IF;
    IF p_state IS NULL OR p_state NOT IN ('under_review', 'accepted', 'rejected') THEN
        RAISE EXCEPTION 'CR04: % is not a resolution status (under_review, accepted, '
            'rejected); nothing was written', COALESCE(p_state, 'NULL')
            USING ERRCODE = '22023';
    END IF;
    -- 461: answered by a resolution claim, so answered again only by another.
    IF EXISTS (SELECT 1 FROM public.claim_resolutions r
                WHERE r.decided_challenge_id = p_challenge
                   OR r.taken_over_ids @> ARRAY[p_challenge]) THEN
        RAISE EXCEPTION 'RSV04: this challenge has a resolution claim; a new resolution answers '
            'it again; nothing was written' USING ERRCODE = '55000';
    END IF;
    UPDATE public.challenges
       SET state = p_state,
           resolved_by = v_principal,
           resolution_details = p_details,
           resolved_at = CASE WHEN p_state IN ('accepted', 'rejected') THEN now()
                              ELSE resolved_at END
     WHERE id = p_challenge;
    INSERT INTO public.security_events (event_type, agent_id, success, details)
    VALUES ('challenges.claim_owner_resolution', v_principal, true,
            jsonb_build_object(
                'challenge_id',             p_challenge,
                'claim_id',                 v_claim,
                'claim_owner_group_id',     v_claim_owner,
                'challenge_owner_group_id', v_row_owner,
                'writer_owned',             v_writer_owned,
                'state_before',             v_before,
                'state_after',              p_state,
                'resolver_agent_id',        v_principal,
                'migration',                168));
END $$;

-- The challenger's own withdrawal is a plain UPDATE of the row (170), so the
-- record hears of it here. Refuses RSV09 (55000): the challenge shows a
-- conflict's answer, which its filer does not take back alone.
CREATE FUNCTION public.epigraph_resolution_challenge_withdrawn() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_keys text[];
BEGIN
    IF EXISTS (SELECT 1 FROM public.claim_resolutions r
                WHERE r.subject_kind = 'conflict'
                  AND (r.decided_challenge_id = NEW.id OR r.taken_over_ids @> ARRAY[NEW.id])) THEN
        RAISE EXCEPTION 'RSV09: this challenge shows how a conflict between two claims was '
            'decided; resolve the conflict again, or challenge the resolution claim; nothing '
            'was written' USING ERRCODE = '55000';
    END IF;
    IF EXISTS (SELECT 1 FROM public.claim_resolutions r WHERE r.filed_ids @> ARRAY[NEW.id]) THEN
        PERFORM public.epigraph_resolution_lock(ARRAY[NEW.claim_id]);
        SELECT array_agg(DISTINCT l.o_key) INTO v_keys
          FROM public.epigraph_resolution_lineage(ARRAY[NEW.claim_id]) l
         WHERE l.o_key IS NOT NULL;
        PERFORM public.epigraph_resolution_project(v_keys);
    END IF;
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_resolution_challenge_withdrawn() FROM PUBLIC;
CREATE TRIGGER challenges_resolution_withdrawn
    AFTER UPDATE OF state ON public.challenges
    FOR EACH ROW
    WHEN (NEW.state = 'withdrawn' AND OLD.state IS DISTINCT FROM 'withdrawn')
    EXECUTE FUNCTION public.epigraph_resolution_challenge_withdrawn();

-- ===================================================================
-- 6. A RESOLUTION FOLLOWS ITS CLAIMS
-- ===================================================================
-- Where a resolution must be: section 2's home of the claims its words are
-- about, or, when those are private in different groups, its author's own
-- group, whose member wrote the words.
CREATE FUNCTION public.epigraph_resolution_tenancy(p_resolution uuid)
RETURNS TABLE (o_owner uuid, o_visibility character varying(16))
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    RETURN QUERY
        SELECT h.o_owner, h.o_visibility
          FROM public.claim_resolutions r
          CROSS JOIN LATERAL public.epigraph_resolution_home(
              CASE WHEN r.own_home THEN ARRAY[r.settled_claim_id]
                   ELSE ARRAY[r.claim_lo, r.claim_hi] END, r.settled_claim_id) h
         WHERE r.resolution_claim_id = p_resolution;
    IF NOT FOUND THEN
        RETURN QUERY
            SELECT g.id, 'group'::character varying(16)
              FROM public.claims c
              JOIN public.groups g ON g.kind = 'personal'
                                  AND g.did_key = 'did:epigraph:personal:' || c.agent_id::text
             WHERE c.id = p_resolution;
    END IF;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_resolution_tenancy(uuid) FROM PUBLIC;

-- * Its claims private: it goes where they are.
-- * Its claims public and it is public: it goes to the settled claim's owner,
--   with the authority to settle a challenge on it.
-- * Its claims public again and it was public until one of them narrowed: it
--   is public again. The words were public under exactly these claims before.
-- * Its claims public and it was written, or put, private: it stays.
CREATE FUNCTION public.epigraph_claim_resolutions_follow() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE r record; t record; v_narrowed boolean;
BEGIN
    -- The record of NEW itself, when NEW is a resolution claim. Whoever moves
    -- it by hand decides for good, so `narrowed` goes; the loop below puts it
    -- back for its own moves.
    UPDATE public.claim_resolutions x
       SET owner_group_id = NEW.owner_group_id, visibility = NEW.visibility, narrowed = false
     WHERE x.resolution_claim_id = NEW.id
       AND (x.owner_group_id, x.visibility, x.narrowed)
           IS DISTINCT FROM (NEW.owner_group_id, NEW.visibility, false);
    -- Every resolution that names NEW. Its own update fires this again, for
    -- the resolutions that name IT.
    FOR r IN SELECT x.resolution_claim_id AS id, x.narrowed, x.visibility
               FROM public.claim_resolutions x
              WHERE x.claim_lo = NEW.id OR x.claim_hi = NEW.id
              ORDER BY x.resolution_claim_id LOOP
        SELECT h.o_owner, h.o_visibility INTO t FROM public.epigraph_resolution_tenancy(r.id) h;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'RSV07: resolution claim % names claims private in different groups '
                'and its author has no group of its own to hold it; nothing was changed', r.id
                USING ERRCODE = '42501';
        END IF;
        CONTINUE WHEN t.o_visibility = 'public' AND r.visibility <> 'public' AND NOT r.narrowed;
        v_narrowed := t.o_visibility <> 'public' AND (r.narrowed OR r.visibility = 'public');
        UPDATE public.claims c
           SET owner_group_id = t.o_owner, visibility = t.o_visibility
         WHERE c.id = r.id
           AND (c.owner_group_id, c.visibility) IS DISTINCT FROM (t.o_owner, t.o_visibility);
        IF FOUND THEN
            UPDATE public.claim_resolutions x SET narrowed = v_narrowed
             WHERE x.resolution_claim_id = r.id AND x.narrowed <> v_narrowed;
        END IF;
    END LOOP;
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_claim_resolutions_follow() FROM PUBLIC;
CREATE TRIGGER claims_resolutions_follow
    AFTER UPDATE OF owner_group_id, visibility ON public.claims
    FOR EACH ROW
    WHEN ((OLD.owner_group_id, OLD.visibility)
          IS DISTINCT FROM (NEW.owner_group_id, NEW.visibility))
    EXECUTE FUNCTION public.epigraph_claim_resolutions_follow();

-- Private claims: exactly where they are. Public claims: public only with the
-- settled claim's owner, and never when its words are kept to one side;
-- private anywhere, for that shows it to fewer.
CREATE FUNCTION public.epigraph_claim_resolution_width_guard() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE t record; v_own_home boolean;
BEGIN
    SELECT r.own_home INTO v_own_home FROM public.claim_resolutions r
     WHERE r.resolution_claim_id = NEW.id;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    SELECT h.o_owner, h.o_visibility INTO t FROM public.epigraph_resolution_tenancy(NEW.id) h;
    IF FOUND AND (CASE
           WHEN t.o_visibility <> 'public' OR NEW.visibility = 'public'
               THEN (NEW.owner_group_id, NEW.visibility) = (t.o_owner, t.o_visibility)
                    AND NOT (v_own_home AND NEW.visibility = 'public')
           ELSE true END) THEN
        RETURN NULL;
    END IF;
    RAISE EXCEPTION 'RSV06: claim % is a resolution and stays where the claims it settles can be '
        'read; move those claims and it follows; nothing was changed', NEW.id
        USING ERRCODE = '42501';
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_claim_resolution_width_guard() FROM PUBLIC;
-- AFTER, so that one statement may move a resolution and its claims together:
-- the check reads where the whole statement left them.
CREATE TRIGGER claims_resolution_width_guard
    AFTER UPDATE OF owner_group_id, visibility ON public.claims
    FOR EACH ROW
    WHEN ((OLD.owner_group_id, OLD.visibility)
          IS DISTINCT FROM (NEW.owner_group_id, NEW.visibility))
    EXECUTE FUNCTION public.epigraph_claim_resolution_width_guard();

-- RSV08 (55000): a resolution is not superseded, retracted or merged away. It
-- says what somebody decided; a different answer is a new resolution.
CREATE FUNCTION public.epigraph_claim_resolution_not_retired() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.claim_resolutions r WHERE r.resolution_claim_id = NEW.id) THEN
        RAISE EXCEPTION 'RSV08: claim % is a resolution and is not superseded, retracted or '
            'merged; resolve the same challenge or conflict again, or challenge this claim; '
            'nothing was changed', NEW.id USING ERRCODE = '55000';
    END IF;
    RETURN NEW;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_claim_resolution_not_retired() FROM PUBLIC;
CREATE TRIGGER claims_resolution_not_retired
    BEFORE UPDATE OF is_current ON public.claims
    FOR EACH ROW
    WHEN (COALESCE(OLD.is_current, true) AND NEW.is_current IS FALSE)
    EXECUTE FUNCTION public.epigraph_claim_resolution_not_retired();

-- ===================================================================
-- 7. SEALING
-- ===================================================================
-- A seal encrypts a claim's words. A resolution of a challenge on that claim
-- says in its own words what was wrong or right with it, and may live in
-- another group, so its words go with the claim's: every resolution that names
-- a sealed claim, or names such a resolution, keeps its record, author and
-- links, and loses its text, vectors, evidence, reasons and details. What its decision
-- did stands. Unsealing does not bring the words back.
--
-- A resolution kept to the settled claim's side (own_home) goes with that claim
-- only: its readers may not know the other one, so the seal of that other claim
-- neither shows there nor takes that side's words. Only the copy of an earlier
-- answer on the sealed claim goes from its record, which nobody reads who cannot
-- read both claims.
--
-- Fired by the ciphertext row, so no seal can leave it out. A resolution that
-- is itself sealed has its words in its own ciphertext and is left to the
-- seal. An outsider's own challenge keeps its text, as on the claim itself
-- (ruling R-5), under the same reading rule.
CREATE FUNCTION public.epigraph_resolution_scrub() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_sealed uuid[]; v_all uuid[]; v_mine uuid[]; v_held uuid[];
BEGIN
    SELECT array_agg(n.claim_id) INTO v_sealed FROM sealed n;
    -- A resolver who cannot read the sealed claim takes no lock on it, so one
    -- may be at work on a resolution found here. The record it writes holds the
    -- claims it names: lock what was found, by id, and search again until
    -- nothing is new. Every later statement works on rows locked here.
    LOOP
        WITH RECURSIVE about(id) AS (
            SELECT unnest(v_sealed)
            UNION
            SELECT r.resolution_claim_id
              FROM about a JOIN public.claim_resolutions r
                ON a.id = r.settled_claim_id
                OR (NOT r.own_home AND a.id IN (r.claim_lo, r.claim_hi, r.winner_id)))
        SELECT array_agg(a.id),
               array_agg(a.id) FILTER (WHERE NOT EXISTS (
                   SELECT 1 FROM public.claim_encryption e WHERE e.claim_id = a.id))
          INTO v_all, v_mine FROM about a;
        EXIT WHEN v_all IS NULL OR v_all <@ v_held;
        PERFORM 1 FROM public.claims c WHERE c.id = ANY (v_all) ORDER BY c.id FOR UPDATE;
        v_held := v_all;
    END LOOP;

    UPDATE public.claim_resolutions r
       SET details = NULL,
           prior_decision = (SELECT jsonb_agg(p.v || '{"resolution_details": null}' ORDER BY p.n)
                               FROM jsonb_array_elements(r.prior_decision)
                                    WITH ORDINALITY p(v, n))
     WHERE r.resolution_claim_id = ANY (v_all)
       AND (r.details IS NOT NULL OR r.prior_decision IS NOT NULL);
    -- A resolution kept to the other side of a conflict stays, but not what it
    -- copied of an earlier answer on a claim that goes.
    UPDATE public.claim_resolutions r
       SET prior_decision = (
               SELECT jsonb_agg(CASE WHEN (p.v ->> 'claim_id')::uuid = ANY (v_all)
                                     THEN p.v || '{"resolution_details": null}' ELSE p.v END
                                ORDER BY p.n)
                 FROM jsonb_array_elements(r.prior_decision) WITH ORDINALITY p(v, n))
     WHERE r.own_home AND r.prior_decision IS NOT NULL
       AND (r.claim_lo = ANY (v_all) OR r.claim_hi = ANY (v_all))
       AND NOT r.resolution_claim_id = ANY (v_all);
    UPDATE public.challenges ch SET resolution_details = NULL
     WHERE ch.claim_id = ANY (v_all) AND ch.resolution_details IS NOT NULL;
    UPDATE public.learning_events l SET resolution = '[sealed]', lesson = '[sealed]',
                                        extraction_adjustments = NULL
     WHERE l.conflict_claim_a = ANY (v_all) OR l.conflict_claim_b = ANY (v_all)
        OR l.challenge_id IN (SELECT ch.id FROM public.challenges ch
                               WHERE ch.claim_id = ANY (v_all));
    IF v_mine IS NULL THEN
        RETURN NULL;
    END IF;

    UPDATE public.claims c
       SET content = '[sealed:x' || replace(c.id::text, '-', '') || ']',
           content_hash = sha256(convert_to('[sealed:x' || replace(c.id::text, '-', '') || ']',
                                            'UTF8')),
           signature = NULL, signer_id = NULL, embedding = NULL, embedding_3072 = NULL,
           properties = '{}'
     WHERE c.id = ANY (v_mine);
    -- After the claim rows are locked: whoever writes a vector holds its claim,
    -- so one under way has committed by now and is seen here.
    DELETE FROM public.claim_embeddings v WHERE v.claim_id = ANY (v_mine);
    UPDATE public.claim_versions v
       SET content = '[sealed:x' || replace(v.claim_id::text, '-', '') || ']'
     WHERE v.claim_id = ANY (v_mine);
    UPDATE public.evidence e
       SET raw_content = '[sealed]',
           content_hash = sha256(convert_to('[sealed:x' || replace(e.id::text, '-', '') || ']',
                                            'UTF8')),
           signature = NULL, signer_id = NULL, embedding = NULL, embedding_3072 = NULL,
           properties = '{}', source_url = NULL
     WHERE e.claim_id = ANY (v_mine);
    -- After the evidence rows are locked: whoever writes an evidence vector holds
    -- its evidence row and not the claim.
    DELETE FROM public.evidence_embeddings v USING public.evidence e
     WHERE e.id = v.evidence_id AND e.claim_id = ANY (v_mine);
    UPDATE public.reasoning_traces t
       SET explanation = '[sealed]', labels = '{}', properties = '{}'
     WHERE t.claim_id = ANY (v_mine);
    -- The row is what says a challenge is open, and a seal decides nothing.
    UPDATE public.challenges ch SET explanation = '[sealed]'
     WHERE ch.claim_id = ANY (v_mine) AND NOT ch.writer_owned;
    INSERT INTO public.security_events (event_type, agent_id, success, details)
    VALUES ('challenges.resolution_sealed', NULL, true,
            jsonb_build_object('resolution_claim_ids', v_mine, 'migration', 461));
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_resolution_scrub() FROM PUBLIC;
CREATE TRIGGER claim_encryption_scrubs_resolutions
    AFTER INSERT ON public.claim_encryption
    REFERENCING NEW TABLE AS sealed
    FOR EACH STATEMENT
    EXECUTE FUNCTION public.epigraph_resolution_scrub();

-- ===================================================================
-- 8. OWNERSHIP AND GRANTS
-- ===================================================================
DO $$
DECLARE f text;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        FOREACH f IN ARRAY ARRAY[
            'epigraph_resolution_home(uuid[], uuid)',
            'epigraph_resolution_readable(uuid)',
            'epigraph_resolution_subject(text)',
            'epigraph_resolution_answer(uuid)',
            'epigraph_resolution_statuses(uuid[])',
            'epigraph_resolution_lineage(uuid[])',
            'epigraph_resolution_lock(uuid[])',
            'epigraph_resolution_lock_challenge(uuid)',
            'epigraph_resolution_begin(uuid, uuid, uuid, uuid, text)',
            'epigraph_resolution_project(text[])',
            'epigraph_resolution_record(uuid, uuid, uuid, uuid, uuid, text, uuid[], jsonb)',
            'epigraph_resolution_challenge_withdrawn()',
            'epigraph_resolution_tenancy(uuid)',
            'epigraph_claim_resolutions_follow()',
            'epigraph_claim_resolution_width_guard()',
            'epigraph_claim_resolution_not_retired()',
            'epigraph_resolution_scrub()'] LOOP
            EXECUTE 'ALTER FUNCTION public.' || f || ' OWNER TO epigraph_maintenance';
        END LOOP;
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 461 functions '
                     'stay owned by the migration runner.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        FOREACH f IN ARRAY ARRAY[
            'epigraph_resolution_statuses(uuid[])',
            'epigraph_resolution_lock_challenge(uuid)',
            'epigraph_resolution_begin(uuid, uuid, uuid, uuid, text)',
            'epigraph_resolution_record(uuid, uuid, uuid, uuid, uuid, text, uuid[], jsonb)'] LOOP
            EXECUTE 'GRANT EXECUTE ON FUNCTION public.' || f || ' TO epigraph_app';
        END LOOP;
    END IF;
END $$;
