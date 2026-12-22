-- Migration 445: the record a privatization seal leaves of the themes it
-- touched is written and read by the maintenance session only.
--
-- EVIDENCE
-- Backlog ab53f23d, what its first fix left open. A seal takes the claim out
-- of its theme and records the theme's id in one unattributed
-- `security_events` row of type `privatization.seal_themes_touched`, so a
-- maintenance run can relabel exactly those themes. Changing the theme row
-- itself would tell every reader of the theme that a member was just sealed.
-- On the application role that record was still
--   * READ by an instance admin, through `security_events_read`'s admin arm
--     (129, 169) unarmed and through 126's `security_events_elevated_read`
--     when elevated. The seal routes require an instance admin, so the
--     sealing actor's own session read it;
--   * WRITTEN by any session: 077's `security_events_append` admits every
--     unattributed row, so a record could be forged. A forged one only has a
--     theme relabelled from its public members, which discloses nothing.
--
-- CHANGE: two RESTRICTIVE policies, each AND-ed with the policies that exist.
-- No existing policy is re-stated.
--   * `security_events_seal_themes_read`, FOR SELECT: a row of this type is
--     read only under `epigraph_bypass()`, the maintenance session. It
--     narrows EVERY permissive read arm at once, the elevated one included,
--     which an edit of `security_events_read` would not. The definer arm its
--     siblings carry is left out on purpose: no definer reads this type, and
--     without the arm one that returned events by id could not relay it.
--   * `security_events_seal_themes_privileged`, FOR INSERT: a row of this
--     type is written only by the maintenance session or a maintenance-owned
--     definer frame (207's shape). There is no `created_at = now()` conjunct,
--     which some siblings have: the seal stamps the record with the time it
--     was written, not the transaction's start, so that a relabel run can
--     chain cutoffs (`label_themes_llm.py --relabel-sealed-since`).
-- The type is matched whole, ignoring case and surrounding blanks (396's
-- form). The rest of the `privatization.` prefix is not reserved.
--
-- WHAT IT DOES NOT PROVE. A row written BEFORE this migration may be forged:
-- nothing on it says which session wrote it. Reading a forged one is harmless
-- (above). A holder of the maintenance DSN can still write any row.
--
-- WHO LOSES A READ: a custodian's application session, elevated or not, for
-- this one type. Every other row reads as before, and `/api/v1/audit/security`
-- simply omits it.
--
-- ROLLOUT. Policy DDL on a busy table: one transaction, 3 s `lock_timeout`,
-- drop-before-create, rerunnable. No data changes. Either order with the
-- binary: a seal runs on the maintenance session, before and after.
--
-- UNDO: `docs/runbooks/445-undo.sql`.

SET LOCAL lock_timeout = '3s';

DROP POLICY IF EXISTS security_events_seal_themes_read ON public.security_events;
CREATE POLICY security_events_seal_themes_read ON public.security_events
    AS RESTRICTIVE FOR SELECT TO PUBLIC
    USING (
        lower(btrim(event_type)) <> 'privatization.seal_themes_touched'
        OR (SELECT public.epigraph_bypass()));

DROP POLICY IF EXISTS security_events_seal_themes_privileged ON public.security_events;
CREATE POLICY security_events_seal_themes_privileged ON public.security_events
    AS RESTRICTIVE FOR INSERT TO PUBLIC
    WITH CHECK (
        lower(btrim(event_type)) <> 'privatization.seal_themes_touched'
        OR (SELECT public.epigraph_bypass())
        OR (SELECT public.epigraph_definer_bypass()));
