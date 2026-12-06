-- 395_claim_withdrawals.sql
-- A durable record of each claim an operator WITHDREW: retired with no
-- successor and no `supersedes` link (backlog 83f392fd).
--
-- ===================================================================
-- 1. WHY
-- ===================================================================
--
-- Before this file the only retirements a claim could carry were ones that
-- name where the claim went: a supersession (a successor whose `supersedes`
-- names it), a duplicate mark or a consolidation (the retired row's own
-- `supersedes` names the target), or a workflow deprecation (a marker in the
-- claim's `properties`). A claim that is simply WITHDRAWN, because it should
-- never have been asserted, had no supported path at all, and a bare
-- `UPDATE claims SET is_current = false` leaves nothing to say who retired it,
-- why, on whose decision, or how to put it back.
--
-- `epigraph-operator withdraw-claims` is that path. It retires each listed
-- claim (`is_current = false`, both vectors nulled, through the existing
-- deprecation helper), removes the live edge-keyed BBAs the claim's outgoing
-- edges froze onto current claims (the supersede cascade's inert-source arm,
-- reused), and writes ONE row here per claim, beside one `security_events`
-- row for the run and an undo manifest. `withdraw-claims-reverse` reads the
-- manifest and ends the rows it revives.
--
-- ===================================================================
-- 2. THE ROW, AND THE TYPED-RETIREMENT WORK THAT WILL ADOPT IT
-- ===================================================================
--
-- `public.claim_withdrawals`, one row per withdrawal:
--   claim_id          the withdrawn claim (FK; the row goes with the claim)
--   retired_kind      'withdrawal', and nothing else yet. The column carries
--                     the vocabulary the planned typed retirement record on
--                     claims will use, so its backfill can read this table
--                     and type each live row 'withdrawal' without guessing
--                     from `is_current` and a NULL `supersedes`.
--   run_id            the operator run that withdrew it (its manifest and
--                     its `security_events` row carry the same id)
--   retired_by        the registered human operator the act is attributed to
--   retired_at        when
--   reason, ruling    why, and the decision the act carries out (both
--                     non-blank)
--   prior_truth_value the claim's truth value before the act (the deprecation
--                     helper writes its 0.05 sentinel); what a reversal puts
--                     back
--   reverted_at, reverted_by, reverted_run_id
--                     set together, once, by the reversal; a reverted row is
--                     kept as history, never deleted
--
-- At most one LIVE (unreverted) row per claim (`claim_withdrawals_one_live`):
-- a claim is withdrawn once until a reversal ends it, and a later withdrawal
-- of the revived claim is a new row.
--
-- ===================================================================
-- 3. WHO READS AND WRITES IT
-- ===================================================================
--
-- Only the maintenance role. The operator verbs run on the maintenance DSN;
-- the application role holds no privilege on the table at all (077's default
-- privileges are taken back below), so no request path reads or writes it.
-- The maintenance role holds SELECT, INSERT, and UPDATE of the three revert
-- columns only: a row's claim, kind, run, operator, reason, ruling and prior
-- value are never edited, and no role but the owner may DELETE one (the
-- claim's own delete cascades as the table owner).
--
-- No row security: with no application privilege there is no tenant-scoped
-- reader to filter (272's `bug_report_intake_marks` posture). The table has a
-- `claim_id`, so 069's protected set reaches it; it gets a `tenancy_exempt`
-- row, not tenancy columns. Tenancy columns would say a group owns the record
-- and that its members may read it; no tenant session reads it, and the claim
-- it names keeps its own tenancy, which a regroup of the claim moves without
-- touching this row.
--
-- ===================================================================
-- 4. DEPLOY ORDER AND UNDO
-- ===================================================================
--
-- Apply BEFORE running an `epigraph-operator` binary that carries
-- `withdraw-claims`: without the table its apply fails (42P01) and writes
-- nothing. Nothing else reads the table, so an older binary is unaffected.
--
-- UNDO: `docs/runbooks/395-undo.sql`. It DISCARDS every withdrawal record
-- (the withdrawn claims stay retired; their manifests still describe them);
-- run it only after rolling the operator binary back, and only if no reversal
-- will be needed (the reversal reads these rows).
SET LOCAL lock_timeout = '3s';

CREATE TABLE public.claim_withdrawals (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    claim_id          uuid NOT NULL REFERENCES public.claims(id) ON DELETE CASCADE,
    retired_kind      text NOT NULL DEFAULT 'withdrawal'
                          CONSTRAINT claim_withdrawals_kind CHECK (retired_kind = 'withdrawal'),
    run_id            uuid NOT NULL,
    retired_by        uuid NOT NULL REFERENCES public.agents(id),
    retired_at        timestamptz NOT NULL DEFAULT now(),
    reason            text NOT NULL CONSTRAINT claim_withdrawals_reason_present
                          CHECK (btrim(reason) <> ''),
    ruling            text NOT NULL CONSTRAINT claim_withdrawals_ruling_present
                          CHECK (btrim(ruling) <> ''),
    prior_truth_value double precision,
    reverted_at       timestamptz,
    reverted_by       uuid REFERENCES public.agents(id),
    reverted_run_id   uuid,
    CONSTRAINT claim_withdrawals_revert_whole CHECK (
        (reverted_at IS NULL) = (reverted_by IS NULL)
        AND (reverted_at IS NULL) = (reverted_run_id IS NULL))
);

CREATE UNIQUE INDEX claim_withdrawals_one_live
    ON public.claim_withdrawals (claim_id) WHERE reverted_at IS NULL;
CREATE INDEX claim_withdrawals_run ON public.claim_withdrawals (run_id);

COMMENT ON TABLE public.claim_withdrawals IS
    'Migration 395: one row per claim an operator withdrew (retired with no successor and '
    'no supersedes link) through epigraph-operator withdraw-claims; retired_kind is the '
    'typed-retirement vocabulary (withdrawal). Maintenance-only; a reversal stamps the '
    'reverted_* columns and the row is kept.';

REVOKE ALL ON public.claim_withdrawals FROM PUBLIC;

-- ===================================================================
-- GRANTS, guarded as every such block since 060 is. 077's default
-- privileges hand the application role DML on a new table: taken back here,
-- all of it.
-- ===================================================================
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_maintenance') THEN
        EXECUTE 'GRANT SELECT, INSERT ON public.claim_withdrawals TO epigraph_maintenance';
        EXECUTE 'GRANT UPDATE (reverted_at, reverted_by, reverted_run_id) '
                'ON public.claim_withdrawals TO epigraph_maintenance';
    ELSE
        RAISE NOTICE 'epigraph tenancy: role epigraph_maintenance absent; 395''s '
                     'claim_withdrawals is reachable by its owner only.';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'epigraph_app') THEN
        EXECUTE 'REVOKE ALL ON public.claim_withdrawals FROM epigraph_app';
    END IF;
END $$;

-- 069's coverage rule: a relation with a `claim_id` carries both tenancy
-- columns or a `tenancy_exempt` row. Section 3 says why this one gets the
-- row. `reviewed_by` is 'PENDING', as 272's: nobody has reviewed this
-- exemption yet, and the registry's ratchet on unreviewed rows (at most 12;
-- 077 reviewed two of 069's twelve and 240 removed a third) still holds with
-- it.
INSERT INTO public.tenancy_exempt (table_name, reason, residual, reviewed_by) VALUES
('claim_withdrawals',
 'Migration 395: a maintenance-only ledger of operator withdrawals (one row per withdrawn '
 'claim: run, operator, reason, ruling, prior truth value, reversal stamp), written and '
 'read only by the epigraph-operator withdraw verbs on the maintenance DSN. No row '
 'security and no tenancy columns: the application role holds no privilege on it, so no '
 'tenant-scoped session reads it, and each row names a claim whose own tenancy governs '
 'every join to it.',
 'A login holding the maintenance role (or a superuser) reads which claims were '
 'withdrawn, by whom, when and why, across every owner group, including claims in a '
 'group it is not a member of. The reason and ruling are operator text, not claim '
 'content. The application role learns nothing from the table.',
 'PENDING')
ON CONFLICT (table_name) DO NOTHING;
