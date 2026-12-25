-- Migration 499: the claims a widening act's repair names are read by the
-- maintenance session only.
--
-- EVIDENCE
-- Backlog wave M1222-245. The maintenance replay follows a publicize, a share
-- or a privatization plan's revert up over the claims downstream, whoever may
-- read those. It keeps their ids in two unattributed `security_events` rows:
--   * `cascade.widening_continued`: where the next pass goes on;
--   * `cascade.belief_rederived_ids` of cause `widening`: what was refolded.
-- The replay is their one reader, on the maintenance session. A plan's items
-- are for an admin of its target group (`privatization_plan_items_read`, 129).
--
-- CHANGE: one RESTRICTIVE policy, AND-ed with the policies that exist. No
-- existing policy is re-stated.
--   * `security_events_widening_repair_read`, FOR SELECT: those rows are read
--     only under `epigraph_bypass()`, the maintenance session. It narrows every
--     permissive read arm at once, the elevated one (126) included, as 445's
--     does. There is no definer arm: no definer reads these rows.
-- Types are matched whole, ignoring case and surrounding blanks (396's form).
-- 117's `security_events_cascade_privileged` already refuses an application
-- session's own `cascade.` row, so there is no insert policy here.
--
-- WHAT STAYS: `cascade.belief_rederived_ids` of every other cause, and the
-- counts of a widening repair (`cascade.admin_applied`,
-- `cascade.belief_rederived`), read as 169 has them. `/api/v1/audit/security`
-- omits the narrowed rows.
--
-- ROLLOUT. Policy DDL on a busy table: one transaction, 3 s `lock_timeout`,
-- drop-before-create, rerunnable. No data changes. Either order with the
-- binary; with it or before it, no such row is ever read elsewhere.
--
-- UNDO: `docs/runbooks/499-undo.sql`.

SET LOCAL lock_timeout = '3s';

DROP POLICY IF EXISTS security_events_widening_repair_read ON public.security_events;
CREATE POLICY security_events_widening_repair_read ON public.security_events
    AS RESTRICTIVE FOR SELECT TO PUBLIC
    USING (
        (lower(btrim(event_type)) <> 'cascade.widening_continued'
         AND (lower(btrim(event_type)) <> 'cascade.belief_rederived_ids'
              OR (details->>'cause') IS DISTINCT FROM 'widening'))
        OR (SELECT public.epigraph_bypass()));
