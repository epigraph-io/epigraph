-- 368 measure (backlog 67befd57): edges incident to a GROUP-private workflow
-- that a session which cannot read that workflow can still read. Run on a
-- maintenance session (row security would hide the very rows it counts).
--
-- Migration 368 re-meets a workflow's edges when its row is re-tenanted from
-- then on; it does not re-meet edges left stale by an earlier re-tenant. An
-- edge's readers are a subset of the workflow's readers only when the edge is
-- `group` and the workflow's group is its owner or its co-owner (an edge with
-- a co-owner is read by a member of both). Every other incident edge is
-- counted: one left public by a narrowing, and one left in the OLD group by a
-- move between groups (no backfill settles that one). The COALESCE keeps a
-- NULL co-owner from turning the comparison NULL and dropping the row.
--
-- 0 expected. A non-zero count is an operator decision (re-meet the edges,
-- for example by re-tenanting the workflow through a path that re-meets).
SELECT count(DISTINCT e.id)
  FROM edges e
  JOIN workflows w
    ON (e.source_type = 'workflow' AND e.source_id = w.id)
    OR (e.target_type = 'workflow' AND e.target_id = w.id)
 WHERE w.visibility = 'group'
   AND NOT COALESCE(
         e.visibility = 'group'
         AND (e.owner_group_id = w.owner_group_id
              OR e.co_owner_group_id = w.owner_group_id),
         false);
