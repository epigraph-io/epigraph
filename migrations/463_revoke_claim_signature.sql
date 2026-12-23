-- 463: a claim signature is revoked through one scope-gated, audited definer
-- (backlog 02962931).
--
-- ===================================================================
-- 1. WHY
-- ===================================================================
--
-- `POST /api/v1/claims/:id/revoke-signature` wrote its audit row and its
-- `UPDATE claims SET signature = NULL, signer_id = NULL` on an UNSTAMPED
-- application transaction. `claims` has row security FORCED, and
-- `claims_tenancy`'s WITH CHECK asks that the row's owning group be in the
-- session's writable set, which is empty on an unstamped session. So on the
-- application role the route revoked nothing: a public claim's write was
-- refused by row security, and a group claim was not found.
--
-- Revocation is an act of the `claims:revoke-signature` scope, not of claim
-- control: the revoker need not write the claim's owning group. Stamping the
-- transaction with the owning group on the revoker's behalf would lend the
-- caller a write authority it does not hold, for every column, and record
-- nothing about it. This file follows 111 instead: one narrow definer.
--
-- ===================================================================
-- 2. THE FUNCTION
-- ===================================================================
--
-- `epigraph_revoke_claim_signature(client, jti, claim, reason, superseded_by,
-- expected_prefix)`:
--
--   (a) THE REVOKER IS THE SESSION PRINCIPAL (`epigraph_principal_id()`),
--       never a parameter. None, or an elevated (read-only) session: SGR01.
--   (b) THE GRANT IS RE-CHECKED on the record the token was minted from, as
--       111 does: `oauth_clients` row `client` is active, bound to the
--       principal, and grants `claims:revoke-signature`. Otherwise SGR02. A
--       client suspended or de-scoped after its token was minted loses the
--       act at once.
--   (c) ONLY A CLAIM THE SESSION READS. The body runs under
--       `epigraph_definer_bypass()`, so it applies `claims_tenancy`'s USING
--       itself (public, or owned by one of `epigraph_session_groups()`). Any
--       other claim is `not_found`, like an id that does not exist; the same
--       holds for `superseded_by`.
--   (d) It writes the `claim_signature_revocations` row, nulls `signature`
--       and `signer_id` together (073's CHECK), and appends one immutable
--       `security_events` row (`claims.revoke_signature`) naming the revoker,
--       the client and the token. All three commit together or not at all.
--
-- It returns a `status`: `revoked`, or `not_found`, `not_signed` (with the
-- last revocation, if any), `prefix_mismatch` or `superseded_by_not_found`,
-- each with nothing written. The claim row is locked before it is judged, so
-- two concurrent revocations write one audit row. The lock is FOR NO KEY
-- UPDATE, which excludes another revocation and every signature write but not
-- the foreign-key check of a row that references the claim: under FOR UPDATE
-- two revocations that name each other's claim as `superseded_by` deadlock.
--
-- WHAT REMAINS FORGEABLE. `epigraph.principal_id` is a session setting, for
-- this as for every rule keyed on the principal (docs/tenancy.md). This
-- function gives a holder of the application login no write it did not have.
--
-- ===================================================================
-- 3. OWNERSHIP AND GRANTS
-- ===================================================================
--
-- 111's template: OWNER epigraph_maintenance (load-bearing: under a
-- non-bypassing owner the writes are refused by row security and nothing is
-- revoked), revoked from PUBLIC, EXECUTE to `epigraph_app` and
-- `epigraph_maintenance`.
--
-- UNDO: `docs/runbooks/463-undo.sql`, after the binary is rolled back.

SET LOCAL lock_timeout = '3s';

CREATE FUNCTION public.epigraph_revoke_claim_signature(
    p_client_id       uuid,
    p_token_jti       uuid,
    p_claim_id        uuid,
    p_reason          text,
    p_superseded_by   uuid,
    p_expected_prefix bytea)
RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_revoker    uuid := public.epigraph_principal_id();
    v_groups     uuid[] := COALESCE(public.epigraph_session_groups(), ARRAY[]::uuid[]);
    v_signature  bytea;
    v_signer     uuid;
    v_hash       bytea;
    v_owner      uuid;
    v_prior      jsonb;
    v_id         uuid;
    v_at         timestamptz;
BEGIN
    IF v_revoker IS NULL OR public.epigraph_is_elevated() THEN
        RAISE EXCEPTION 'SGR01: revoking a claim signature needs a session principal '
            '(epigraph.principal_id) that is not elevated; nothing was written'
            USING ERRCODE = '42501';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM public.oauth_clients c
         WHERE c.id = p_client_id
           AND c.agent_id = v_revoker
           AND c.status = 'active'
           AND 'claims:revoke-signature' = ANY (c.granted_scopes)) THEN
        RAISE EXCEPTION 'SGR02: principal % holds no active claims:revoke-signature grant '
            'through client %; nothing was written', v_revoker, p_client_id
            USING ERRCODE = '42501';
    END IF;

    SELECT c.signature, c.signer_id, c.content_hash, c.owner_group_id
      INTO v_signature, v_signer, v_hash, v_owner
      FROM public.claims c
     WHERE c.id = p_claim_id
       AND (c.visibility::text = 'public' OR c.owner_group_id = ANY (v_groups))
       FOR NO KEY UPDATE;
    IF NOT FOUND THEN
        RETURN jsonb_build_object('status', 'not_found');
    END IF;

    IF v_signature IS NULL THEN
        SELECT jsonb_build_object('revocation_id', r.id, 'revoked_by', r.revoked_by,
                                  'revoked_at', r.revoked_at)
          INTO v_prior
          FROM public.claim_signature_revocations r
         WHERE r.claim_id = p_claim_id
         ORDER BY r.revoked_at DESC
         LIMIT 1;
        RETURN jsonb_build_object('status', 'not_signed', 'prior', v_prior);
    END IF;

    IF p_expected_prefix IS NOT NULL
       AND substring(v_signature FROM 1 FOR octet_length(p_expected_prefix))
           IS DISTINCT FROM p_expected_prefix THEN
        RETURN jsonb_build_object('status', 'prefix_mismatch');
    END IF;

    IF p_superseded_by IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM public.claims c
         WHERE c.id = p_superseded_by
           AND (c.visibility::text = 'public' OR c.owner_group_id = ANY (v_groups))) THEN
        RETURN jsonb_build_object('status', 'superseded_by_not_found');
    END IF;

    INSERT INTO public.claim_signature_revocations
        (claim_id, previous_signature, previous_signer_id, previous_content_hash,
         revoked_by, reason, superseded_by)
    VALUES (p_claim_id, v_signature, v_signer, v_hash, v_revoker, p_reason, p_superseded_by)
    RETURNING id, revoked_at INTO v_id, v_at;

    UPDATE public.claims
       SET signature = NULL, signer_id = NULL, updated_at = now()
     WHERE id = p_claim_id;

    INSERT INTO public.security_events (event_type, agent_id, success, details, correlation_id)
    VALUES ('claims.revoke_signature', v_revoker, true,
            jsonb_build_object(
                'claim_id',           p_claim_id,
                'owner_group_id',     v_owner,
                'revocation_id',      v_id,
                'previous_signer_id', v_signer,
                'superseded_by',      p_superseded_by,
                'client_id',          p_client_id,
                'token_jti',          p_token_jti),
            left(p_token_jti::text, 64));

    RETURN jsonb_build_object('status', 'revoked', 'revocation_id', v_id,
                              'previous_signer_id', v_signer, 'revoked_at', v_at);
END
$$;

REVOKE EXECUTE ON FUNCTION public.epigraph_revoke_claim_signature(
    uuid, uuid, uuid, text, uuid, bytea) FROM PUBLIC;

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'ALTER FUNCTION public.epigraph_revoke_claim_signature('
                'uuid, uuid, uuid, text, uuid, bytea) OWNER TO epigraph_maintenance';
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_revoke_claim_signature('
                'uuid, uuid, uuid, text, uuid, bytea) TO epigraph_maintenance';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'GRANT EXECUTE ON FUNCTION public.epigraph_revoke_claim_signature('
                'uuid, uuid, uuid, text, uuid, bytea) TO epigraph_app';
    END IF;
END $$;
