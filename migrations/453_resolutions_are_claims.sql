-- ===================================================================
-- 453: a resolution is a claim, and resolving again challenges it
-- (backlog 915dc064). Design: docs/architecture/resolutions-are-claims.md
-- ===================================================================
--
-- Before: settling a challenge a second time overwrote the first answer
-- (`epigraph_resolve_challenge`), and settling a conflict a second time filed
-- another accepted challenge. Neither answer had its own provenance.
--
-- Now: every accept or reject writes a RESOLUTION CLAIM (by the application,
-- on the caller's stamped transaction) and one append-only row here that says
-- what it settled. A later resolution of the same subject also files an
-- ordinary pending challenge on the resolution in force.
--
-- WHAT THIS FILE ADDS
--   1. `claim_resolutions`, the record. No DML for the application role.
--   2. `epigraph_resolution_home`: who owns and sees a resolution.
--   3. `epigraph_resolution_in_force`: THE rule for which resolution stands.
--      A working reading ("the earlier one stands, disputed, until the
--      challenge on it is settled"); change it by replacing this function.
--   4. `epigraph_resolution_begin` / `_record`: the checks and the write.
--   5. Two triggers on `claims`: a resolution follows the claims it names when
--      they narrow or move, and is never made wider than they are.
--
-- WHAT IT LEAVES ALONE
--   * `epigraph_resolve_challenge` (168) and 170's guard: unchanged. It stays
--     the only writer of the resolution columns; `_record` calls it. A binary
--     older than 453 keeps calling it directly and keeps working.
--   * Existing settled challenges: no row and no claim is written for them.
--   * Belief: nothing here reads or writes a truth value, a mass function, a
--     factor or an edge.
--
-- DEPLOY: apply before a binary built with this change serves. That binary
-- calls `epigraph_resolution_begin` and reads `claim_resolutions`, so on a
-- database below 453 it refuses to resolve and writes nothing.
-- UNDO: docs/runbooks/453-undo.sql.
--
-- LOCKS: CREATE TRIGGER takes SHARE ROW EXCLUSIVE on `claims`, briefly.

SET LOCAL lock_timeout = '3s';

-- ===================================================================
-- 1. THE RECORD
-- ===================================================================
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
    winner_id             uuid REFERENCES public.claims(id) ON DELETE CASCADE,
    -- The verdict on a challenge of `settled_claim_id`.
    verdict               text NOT NULL
        CONSTRAINT claim_resolutions_verdict CHECK (verdict IN ('accepted', 'rejected')),
    -- The challenge row whose state shows the subject's answer. The same for
    -- every resolution of one subject.
    decided_challenge_id  uuid NOT NULL REFERENCES public.challenges(id) ON DELETE CASCADE,
    seq                   integer NOT NULL CONSTRAINT claim_resolutions_seq CHECK (seq >= 1),
    -- The resolution in force when this one was made, and the challenge this
    -- one filed on it. Both NULL when none was in force.
    earlier_resolution_id uuid REFERENCES public.claims(id) ON DELETE SET NULL,
    auto_challenge_id     uuid REFERENCES public.challenges(id) ON DELETE SET NULL,
    -- True when no resolution was in force, so this one was at once.
    opens                 boolean NOT NULL,
    details               jsonb,
    -- What the challenge row said when it was settled before any resolution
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
    CONSTRAINT claim_resolutions_shape CHECK (
        CASE subject_kind
            WHEN 'challenge' THEN claim_hi IS NULL AND winner_id IS NULL
                                  AND settled_claim_id = claim_lo
            ELSE claim_hi IS NOT NULL AND claim_lo < claim_hi
                 AND settled_claim_id IN (claim_lo, claim_hi)
                 AND (winner_id IS NOT NULL) = (verdict = 'accepted')
                 AND winner_id IS DISTINCT FROM settled_claim_id
        END),
    -- One first resolution of a subject, whatever raced.
    CONSTRAINT claim_resolutions_one_per_seq UNIQUE (subject_key, seq)
);
CREATE UNIQUE INDEX claim_resolutions_auto_challenge
    ON public.claim_resolutions (auto_challenge_id) WHERE auto_challenge_id IS NOT NULL;
CREATE INDEX claim_resolutions_decided ON public.claim_resolutions (decided_challenge_id);
CREATE INDEX claim_resolutions_lo ON public.claim_resolutions (claim_lo);
CREATE INDEX claim_resolutions_hi ON public.claim_resolutions (claim_hi)
    WHERE claim_hi IS NOT NULL;
CREATE INDEX claim_resolutions_settled ON public.claim_resolutions (settled_claim_id);
CREATE INDEX claim_resolutions_winner ON public.claim_resolutions (winner_id)
    WHERE winner_id IS NOT NULL;
CREATE INDEX claim_resolutions_earlier ON public.claim_resolutions (earlier_resolution_id)
    WHERE earlier_resolution_id IS NOT NULL;
CREATE INDEX claim_resolutions_group_owner_idx
    ON public.claim_resolutions (owner_group_id) WHERE visibility = 'group';

COMMENT ON TABLE public.claim_resolutions IS
    'Migration 453: one row per resolution claim, saying what it settled. Append-only; written '
    'only by epigraph_resolution_record. Readable only with the resolution claim and every '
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
                 OR EXISTS (SELECT 1 FROM public.claims c WHERE c.id = claim_hi))));

REVOKE ALL ON public.claim_resolutions FROM PUBLIC;
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'GRANT SELECT, INSERT ON public.claim_resolutions TO epigraph_maintenance';
        EXECUTE 'GRANT UPDATE (owner_group_id, visibility) '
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
CREATE FUNCTION public.epigraph_resolution_home(p_lo uuid, p_hi uuid, p_settled uuid)
RETURNS TABLE (o_owner uuid, o_visibility character varying(16))
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_private uuid[];
BEGIN
    SELECT array_agg(DISTINCT c.owner_group_id) INTO v_private
      FROM public.claims c
     WHERE c.id IN (p_lo, p_hi) AND c.visibility IS DISTINCT FROM 'public';
    IF v_private IS NULL THEN
        RETURN QUERY SELECT c.owner_group_id, 'public'::character varying(16)
                       FROM public.claims c WHERE c.id = p_settled;
    ELSIF cardinality(v_private) = 1 THEN
        RETURN QUERY SELECT v_private[1], 'group'::character varying(16);
    END IF;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_resolution_home(uuid, uuid, uuid) FROM PUBLIC;

-- ===================================================================
-- 3. WHICH RESOLUTION IS IN FORCE
-- ===================================================================
-- Mutually recursive with `epigraph_resolution_challenge_state`: whether a
-- resolution stands depends on the challenges on it, whose answers are
-- resolutions too. Each step goes to a LATER resolution, so it ends.
CREATE FUNCTION public.epigraph_resolution_in_force(p_subject_key text)
RETURNS uuid
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_cur uuid; v_seq integer; v_ch uuid; v_next uuid; v_next_seq integer;
BEGIN
    SELECT r.resolution_claim_id, r.seq INTO v_cur, v_seq
      FROM public.claim_resolutions r
     WHERE r.subject_key = p_subject_key AND r.opens
     ORDER BY r.seq DESC LIMIT 1;
    WHILE v_cur IS NOT NULL LOOP
        -- The first challenge on it that was accepted, and still is.
        SELECT ch.id INTO v_ch
          FROM public.challenges ch
         WHERE ch.claim_id = v_cur
           AND public.epigraph_resolution_challenge_state(ch.id) = 'accepted'
         ORDER BY COALESCE((SELECT min(d.created_at) FROM public.claim_resolutions d
                             WHERE d.decided_challenge_id = ch.id),
                           ch.resolved_at, ch.created_at), ch.id
         LIMIT 1;
        IF NOT FOUND THEN
            RETURN v_cur;
        END IF;
        -- Its ground, when that is a later resolution of the same subject:
        -- the one that filed it, or the winner of a conflict between the two.
        SELECT r.resolution_claim_id, r.seq INTO v_next, v_next_seq
          FROM public.claim_resolutions r
         WHERE r.subject_key = p_subject_key AND r.seq > v_seq
           AND (r.auto_challenge_id = v_ch
                OR EXISTS (SELECT 1 FROM public.claim_resolutions k
                            WHERE k.decided_challenge_id = v_ch
                              AND k.subject_kind = 'conflict'
                              AND k.winner_id = r.resolution_claim_id))
         ORDER BY r.seq LIMIT 1;
        IF NOT FOUND THEN
            RETURN NULL;
        END IF;
        v_cur := v_next;
        v_seq := v_next_seq;
    END LOOP;
    RETURN NULL;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_resolution_in_force(text) FROM PUBLIC;

-- The state of a challenge as its resolutions give it; the row's own state
-- when it has none.
CREATE FUNCTION public.epigraph_resolution_challenge_state(p_challenge uuid)
RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_state text; v_claim uuid; v_key text; v_settled uuid; v_verdict text;
BEGIN
    SELECT ch.state, ch.claim_id INTO v_state, v_claim
      FROM public.challenges ch WHERE ch.id = p_challenge;
    SELECT r.subject_key INTO v_key
      FROM public.claim_resolutions r WHERE r.decided_challenge_id = p_challenge LIMIT 1;
    IF v_key IS NULL OR v_state = 'withdrawn' THEN
        RETURN v_state;
    END IF;
    SELECT r.settled_claim_id, r.verdict INTO v_settled, v_verdict
      FROM public.claim_resolutions r
     WHERE r.resolution_claim_id = public.epigraph_resolution_in_force(v_key);
    IF NOT FOUND THEN
        RETURN 'under_review';
    END IF;
    RETURN CASE WHEN v_settled = v_claim THEN v_verdict ELSE 'rejected' END;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_resolution_challenge_state(uuid) FROM PUBLIC;

-- What a reader is told about one resolution claim. No row for a claim the
-- session cannot read, as for one that is no resolution.
CREATE FUNCTION public.epigraph_resolution_status(p_resolution uuid)
RETURNS TABLE (o_in_force boolean, o_disputed boolean)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
    SELECT public.epigraph_resolution_in_force(r.subject_key)
               IS NOT DISTINCT FROM r.resolution_claim_id,
           EXISTS (SELECT 1 FROM public.challenges ch
                    WHERE ch.claim_id = r.resolution_claim_id
                      AND public.epigraph_resolution_challenge_state(ch.id)
                          IN ('pending', 'under_review'))
      FROM public.claim_resolutions r
      JOIN public.claims c ON c.id = r.resolution_claim_id
     WHERE r.resolution_claim_id = p_resolution
       AND (public.epigraph_bypass()
            OR c.visibility = 'public'
            OR c.owner_group_id = ANY (public.epigraph_session_groups()))
$$;
REVOKE EXECUTE ON FUNCTION public.epigraph_resolution_status(uuid) FROM PUBLIC;

-- ===================================================================
-- 4. BEGIN: WHO MAY RESOLVE, AND WHAT THIS RESOLUTION WILL BE
-- ===================================================================
-- Either p_challenge, or p_claim_a, p_claim_b and p_winner. Refuses exactly
-- what `epigraph_resolve_challenge` refuses, with its codes, and:
--   RSV01 (42501) the subject is a conflict, or has a resolution, that this
--        session cannot read;
--   RSV02 (42501) the two claims are private in two different groups;
--   RSV03 (42501) the resolution would belong to a group the session cannot
--        write;
--   RSV04 (55000) `under_review` on a subject that has a resolution claim: it
--        would put aside a recorded answer without a claim saying so.
--
-- One lock for every resolution, taken first and held to the end of the
-- transaction: resolutions are rare acts of people, and a single lock leaves
-- no order in which two of them can wait for each other.
CREATE FUNCTION public.epigraph_resolution_begin(
    p_challenge uuid, p_claim_a uuid, p_claim_b uuid, p_winner uuid, p_verdict text)
RETURNS TABLE (o_kind text, o_key text, o_lo uuid, o_hi uuid, o_settled uuid, o_winner uuid,
               o_verdict text, o_decided uuid, o_seq integer, o_earlier uuid,
               o_owner uuid, o_visibility character varying(16))
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_state text; v_settled_owner uuid; v_named uuid[]; v_n integer;
BEGIN
    IF public.epigraph_principal_id() IS NULL THEN
        RAISE EXCEPTION 'CR01: a resolution needs a session principal to name as the resolver; '
            'nothing was written' USING ERRCODE = '42501';
    END IF;
    IF public.epigraph_is_elevated() THEN
        RAISE EXCEPTION 'CR05: an elevated session writes no challenge; nothing was written'
            USING ERRCODE = '42501';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('epigraph.claim_resolutions', 453));

    IF p_challenge IS NOT NULL THEN
        SELECT ch.claim_id INTO o_settled FROM public.challenges ch WHERE ch.id = p_challenge;
        o_decided := p_challenge;
        SELECT r.subject_key, r.claim_lo, r.claim_hi INTO o_key, o_lo, o_hi
          FROM public.claim_resolutions r
         WHERE r.decided_challenge_id = p_challenge AND r.subject_kind = 'conflict' LIMIT 1;
        IF FOUND THEN
            o_kind := 'conflict';
            o_winner := CASE WHEN p_verdict = 'accepted' THEN
                            CASE WHEN o_settled = o_lo THEN o_hi ELSE o_lo END END;
        ELSE
            o_kind := 'challenge';
            o_key := 'challenge:' || p_challenge::text;
            o_lo := o_settled;
        END IF;
        v_named := ARRAY[o_settled];
    ELSE
        IF p_claim_a IS NULL OR p_claim_b IS NULL OR p_claim_a = p_claim_b
           OR p_winner IS NULL OR p_winner NOT IN (p_claim_a, p_claim_b)
           OR p_verdict IS DISTINCT FROM 'accepted' THEN
            RAISE EXCEPTION 'CR04: a conflict is settled by naming one of two different claims '
                'as the winner; nothing was written' USING ERRCODE = '22023';
        END IF;
        o_kind := 'conflict';
        o_lo := LEAST(p_claim_a, p_claim_b);
        o_hi := GREATEST(p_claim_a, p_claim_b);
        o_key := 'conflict:' || o_lo::text || ':' || o_hi::text;
        o_winner := p_winner;
        o_settled := CASE WHEN p_winner = o_lo THEN o_hi ELSE o_lo END;
        SELECT r.decided_challenge_id INTO o_decided
          FROM public.claim_resolutions r WHERE r.subject_key = o_key LIMIT 1;
        v_named := ARRAY[o_lo, o_hi];
    END IF;

    -- Readable before anything is locked, so a caller never waits on, or
    -- learns of, a row it cannot read. Missing and unreadable are one answer.
    SELECT count(*) INTO v_n FROM public.claims c
     WHERE c.id = ANY (v_named)
       AND (c.visibility = 'public' OR c.owner_group_id = ANY (public.epigraph_session_groups()));
    IF v_n <> cardinality(v_named) THEN
        RAISE EXCEPTION 'CR02: challenge not found' USING ERRCODE = 'P0002';
    END IF;
    -- The named claims, and the claims those settle when they are resolutions
    -- themselves: oldest first, the order in which section 6 re-tenants them.
    -- Their tenancy then holds still until this transaction ends.
    PERFORM 1 FROM public.claims c
     WHERE c.id IN (WITH RECURSIVE up(id) AS (
                        SELECT n FROM unnest(ARRAY[o_lo, o_hi]) n WHERE n IS NOT NULL
                        UNION
                        SELECT x.id FROM up
                          JOIN public.claim_resolutions r ON r.resolution_claim_id = up.id
                          CROSS JOIN LATERAL (VALUES (r.claim_lo), (r.claim_hi)) x(id)
                         WHERE x.id IS NOT NULL)
                    SELECT id FROM up)
     ORDER BY c.created_at, c.id
       FOR SHARE OF c;
    SELECT count(*) INTO v_n FROM public.claims c
     WHERE c.id = ANY (v_named)
       AND (c.visibility = 'public' OR c.owner_group_id = ANY (public.epigraph_session_groups()));
    IF v_n <> cardinality(v_named) THEN
        RAISE EXCEPTION 'CR02: challenge not found' USING ERRCODE = 'P0002';
    END IF;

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
    IF p_verdict = 'under_review'
       AND EXISTS (SELECT 1 FROM public.claim_resolutions r WHERE r.subject_key = o_key) THEN
        RAISE EXCEPTION 'RSV04: this challenge has a resolution claim; challenge that claim to '
            'reopen it; nothing was written' USING ERRCODE = '55000';
    END IF;

    SELECT h.o_owner, h.o_visibility INTO o_owner, o_visibility
      FROM public.epigraph_resolution_home(o_lo, o_hi, o_settled) h;
    o_earlier := public.epigraph_resolution_in_force(o_key);
    IF EXISTS (SELECT 1 FROM public.claims c
                WHERE c.id IN (o_lo, o_hi, o_earlier)
                  AND c.visibility IS DISTINCT FROM 'public'
                  AND NOT (c.owner_group_id = ANY (public.epigraph_session_groups()))) THEN
        RAISE EXCEPTION 'RSV01: this was settled by a decision this session cannot read, so it '
            'cannot be settled again here; nothing was written' USING ERRCODE = '42501';
    END IF;
    IF o_owner IS NULL THEN
        RAISE EXCEPTION 'RSV02: the two claims are private in different groups, and a resolution '
            'would show one group''s claim to the other; nothing was written'
            USING ERRCODE = '42501';
    END IF;
    IF NOT (o_owner = ANY (public.epigraph_writable_groups())) THEN
        RAISE EXCEPTION 'RSV03: the resolution would belong to the private claim''s group, which '
            'this session cannot write; nothing was written' USING ERRCODE = '42501';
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
-- The state of the challenge a resolution claim answers follows what is now in
-- force, and so on upward. Writes no claim and no challenge. A challenge whose
-- claim's group the session cannot write keeps its row; readers ask
-- `epigraph_resolution_challenge_state`.
CREATE FUNCTION public.epigraph_resolution_project(p_resolution uuid)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_claim uuid := p_resolution; v_challenge uuid; v_key text; v_kind text;
        v_want text; v_have text; v_owner uuid; v_details jsonb;
BEGIN
    LOOP
        SELECT r.decided_challenge_id, r.subject_key, r.subject_kind
          INTO v_challenge, v_key, v_kind
          FROM public.claim_resolutions r WHERE r.resolution_claim_id = v_claim;
        EXIT WHEN NOT FOUND;
        v_want := public.epigraph_resolution_challenge_state(v_challenge);
        SELECT ch.state, ch.claim_id, c.owner_group_id INTO v_have, v_claim, v_owner
          FROM public.challenges ch JOIN public.claims c ON c.id = ch.claim_id
         WHERE ch.id = v_challenge;
        IF v_want IS DISTINCT FROM v_have AND v_have <> 'withdrawn'
           AND v_owner = ANY (public.epigraph_writable_groups()) THEN
            -- A conflict's challenge is read by people who may not read the
            -- other claim, so it carries no details.
            SELECT r.details INTO v_details FROM public.claim_resolutions r
             WHERE v_kind = 'challenge'
               AND r.resolution_claim_id = public.epigraph_resolution_in_force(v_key);
            PERFORM public.epigraph_resolve_challenge(v_challenge, v_want, v_details);
        END IF;
    END LOOP;
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_resolution_project(uuid) FROM PUBLIC;

-- p_resolution: the claim the caller just wrote. p_filed: the pending challenge
-- the caller just filed, on the resolution in force (a later resolution) or on
-- the losing claim (the first resolution of a conflict); else NULL.
-- Everything else is decided again here, so nothing `begin` answered is
-- trusted. RSV05 (42501): the claim or the challenge is not what this
-- resolution calls for.
CREATE FUNCTION public.epigraph_resolution_record(
    p_resolution uuid, p_challenge uuid, p_claim_a uuid, p_claim_b uuid, p_winner uuid,
    p_verdict text, p_filed uuid, p_details jsonb)
RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_me uuid := public.epigraph_principal_id();
        b record; v_file_on uuid; v_prior jsonb; v_decided uuid;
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
    v_file_on := COALESCE(b.o_earlier, CASE WHEN b.o_decided IS NULL THEN b.o_settled END);
    IF (v_file_on IS NULL) <> (p_filed IS NULL)
       OR (p_filed IS NOT NULL AND NOT EXISTS (
               SELECT 1 FROM public.challenges ch
                WHERE ch.id = p_filed AND ch.claim_id = v_file_on
                  AND ch.challenger_id = v_me AND ch.state = 'pending'
                  AND NOT EXISTS (SELECT 1 FROM public.claim_resolutions r
                                   WHERE r.auto_challenge_id = ch.id
                                      OR r.decided_challenge_id = ch.id))) THEN
        RAISE EXCEPTION 'RSV05: this resolution files one new challenge of its own, on the '
            'resolution in force or the losing claim, and nothing else; nothing was written'
            USING ERRCODE = '42501';
    END IF;
    v_decided := COALESCE(b.o_decided, p_filed);
    IF b.o_seq = 1 AND b.o_decided IS NOT NULL THEN
        SELECT jsonb_build_object('state', ch.state, 'resolved_by', ch.resolved_by,
                                  'resolved_at', ch.resolved_at,
                                  'resolution_details', ch.resolution_details)
          INTO v_prior
          FROM public.challenges ch
         WHERE ch.id = v_decided AND ch.state IN ('accepted', 'rejected');
    END IF;
    INSERT INTO public.claim_resolutions (
        resolution_claim_id, subject_kind, subject_key, claim_lo, claim_hi, settled_claim_id,
        winner_id, verdict, decided_challenge_id, seq, earlier_resolution_id, auto_challenge_id,
        opens, details, prior_decision, owner_group_id, visibility)
    VALUES (p_resolution, b.o_kind, b.o_key, b.o_lo, b.o_hi, b.o_settled, b.o_winner, p_verdict,
            v_decided, b.o_seq, b.o_earlier,
            CASE WHEN b.o_earlier IS NOT NULL THEN p_filed END,
            b.o_earlier IS NULL, p_details, v_prior, b.o_owner, b.o_visibility);
    -- The first resolution stamps its resolver even when it repeats the state
    -- an older binary left on the row.
    IF b.o_seq = 1 THEN
        PERFORM public.epigraph_resolve_challenge(
            v_decided, p_verdict, CASE WHEN b.o_kind = 'challenge' THEN p_details END);
    END IF;
    PERFORM public.epigraph_resolution_project(p_resolution);
    INSERT INTO public.security_events (event_type, agent_id, success, details)
    VALUES ('challenges.resolution_claim', v_me, true,
            jsonb_build_object(
                'resolution_claim_id',   p_resolution,
                'subject_kind',          b.o_kind,
                'decided_challenge_id',  v_decided,
                'settled_claim_id',      b.o_settled,
                'verdict',               p_verdict,
                'seq',                   b.o_seq,
                'earlier_resolution_id', b.o_earlier,
                'auto_challenge_id',     CASE WHEN b.o_earlier IS NOT NULL THEN p_filed END,
                'owner_group_id',        b.o_owner,
                'resolver_agent_id',     v_me,
                'migration',             453));
END $$;
REVOKE EXECUTE ON FUNCTION public.epigraph_resolution_record(
    uuid, uuid, uuid, uuid, uuid, text, uuid, jsonb) FROM PUBLIC;

-- ===================================================================
-- 6. A RESOLUTION IS NEVER WIDER THAN THE CLAIMS IT NAMES
-- ===================================================================
-- Where a resolution must be when its claims are private in different groups:
-- its author's own group, whose member wrote the words.
CREATE FUNCTION public.epigraph_resolution_tenancy(p_resolution uuid)
RETURNS TABLE (o_owner uuid, o_visibility character varying(16))
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    RETURN QUERY
        SELECT h.o_owner, h.o_visibility
          FROM public.claim_resolutions r
          CROSS JOIN LATERAL public.epigraph_resolution_home(
              r.claim_lo, r.claim_hi, r.settled_claim_id) h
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

CREATE FUNCTION public.epigraph_claim_resolutions_follow() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE r record; t record;
BEGIN
    -- The record of NEW itself, when NEW is a resolution claim.
    UPDATE public.claim_resolutions x
       SET owner_group_id = NEW.owner_group_id, visibility = NEW.visibility
     WHERE x.resolution_claim_id = NEW.id
       AND (x.owner_group_id, x.visibility)
           IS DISTINCT FROM (NEW.owner_group_id, NEW.visibility);
    -- Every resolution that names NEW. Its own update fires this again, for
    -- the resolutions that name IT.
    FOR r IN SELECT x.resolution_claim_id AS id FROM public.claim_resolutions x
              WHERE x.claim_lo = NEW.id OR x.claim_hi = NEW.id
              ORDER BY x.created_at LOOP
        SELECT h.o_owner, h.o_visibility INTO t FROM public.epigraph_resolution_tenancy(r.id) h;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'RSV07: resolution claim % names claims private in different groups '
                'and its author has no group of its own to hold it; nothing was changed', r.id
                USING ERRCODE = '42501';
        END IF;
        -- Only ever narrower: a claim made public leaves its resolutions.
        IF t.o_visibility IS DISTINCT FROM 'public' THEN
            UPDATE public.claims c
               SET owner_group_id = t.o_owner, visibility = t.o_visibility
             WHERE c.id = r.id
               AND (c.owner_group_id, c.visibility)
                   IS DISTINCT FROM (t.o_owner, t.o_visibility);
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

CREATE FUNCTION public.epigraph_claim_resolution_width_guard() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE t record;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.claim_resolutions r
                    WHERE r.resolution_claim_id = NEW.id) THEN
        RETURN NULL;
    END IF;
    SELECT h.o_owner, h.o_visibility INTO t FROM public.epigraph_resolution_tenancy(NEW.id) h;
    IF FOUND AND (t.o_visibility = 'public'
                  OR (NEW.visibility = 'group' AND NEW.owner_group_id = t.o_owner)) THEN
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

-- ===================================================================
-- 7. OWNERSHIP AND GRANTS
-- ===================================================================
DO $$
DECLARE f text;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        FOREACH f IN ARRAY ARRAY[
            'epigraph_resolution_home(uuid, uuid, uuid)',
            'epigraph_resolution_in_force(text)',
            'epigraph_resolution_challenge_state(uuid)',
            'epigraph_resolution_status(uuid)',
            'epigraph_resolution_begin(uuid, uuid, uuid, uuid, text)',
            'epigraph_resolution_project(uuid)',
            'epigraph_resolution_record(uuid, uuid, uuid, uuid, uuid, text, uuid, jsonb)',
            'epigraph_resolution_tenancy(uuid)',
            'epigraph_claim_resolutions_follow()',
            'epigraph_claim_resolution_width_guard()'] LOOP
            EXECUTE 'ALTER FUNCTION public.' || f || ' OWNER TO epigraph_maintenance';
        END LOOP;
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; the 453 functions '
                     'stay owned by the migration runner.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        FOREACH f IN ARRAY ARRAY[
            'epigraph_resolution_status(uuid)',
            'epigraph_resolution_begin(uuid, uuid, uuid, uuid, text)',
            'epigraph_resolution_record(uuid, uuid, uuid, uuid, uuid, text, uuid, jsonb)'] LOOP
            EXECUTE 'GRANT EXECUTE ON FUNCTION public.' || f || ' TO epigraph_app';
        END LOOP;
    END IF;
END $$;
